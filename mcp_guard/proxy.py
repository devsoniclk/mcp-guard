"""stdio JSON-RPC proxy: client <-> mcp-guard <-> MCP server subprocess."""
import json
import os
import re
import subprocess
import sys
import threading
import time
from typing import IO, Any, Dict, List, Optional, Tuple

from .audit import DEFAULT_KEEP, DEFAULT_MAX_BYTES, rotate
from .policy import Guard
from .transport import TransportError

# Requests whose results carry server-controlled text the model will read.
# Listings are here because tool, resource and prompt descriptions are written
# by the server and end up in the model's context, where a description can
# carry instructions just as a tool result can.
SCANNED_METHODS = ("tools/call", "resources/read", "prompts/get",
                   "tools/list", "resources/list", "resources/templates/list", "prompts/list")


WITHHELD = object()      # the caller answers with an error instead of a result

# json parses, and the guard scans, by recursion, so a message nested past
# Python's recursion limit raises RecursionError instead of being checked. Such
# a message is refused rather than forwarded unchecked, and it is answered, so
# no request waits for an answer that the proxy threw away.
TOO_DEEP = "nested too deeply to check"

# A JSON string, or a run of brackets: what _envelope needs to track depth.
_JSON_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|[\[\]{}]+')
_KEY_COLON = re.compile(r"\s*:\s*")


def _envelope(text: str) -> Dict[str, Any]:
    """The top-level scalar members of a JSON object json could not parse.

    A message too deep for ``json.loads`` still has its id and method near the
    surface, in any key order. This reads the text without recursion and keeps
    each member of the outer object, with its value when that is a string, a
    number, true, false or null, and None when it is not: enough to answer the
    request, and to tell a request from an answer. Nothing else is read.
    """
    found: Dict[str, Any] = {}
    if not text.lstrip().startswith("{"):
        return found
    decoder = json.JSONDecoder()
    depth = 0
    for match in _JSON_TOKEN.finditer(text):
        token = match.group()
        if token[0] != '"':
            depth += token.count("{") + token.count("[") - token.count("}") - token.count("]")
            if depth <= 0:
                break
            continue
        if depth != 1:
            continue
        colon = _KEY_COLON.match(text, match.end())
        if colon is None:
            continue                       # a value, not a key
        try:
            key = json.loads(token)
            if text[colon.end():colon.end() + 1] in ("{", "["):
                value = None               # the deep part: never parsed
            else:
                value, _ = decoder.raw_decode(text, colon.end())
        except ValueError:
            continue
        found[key] = value
    return found


def _client_input() -> IO:
    """The client's side of stdin, read as UTF-8 whatever the locale says.

    The stdio binding is UTF-8. Python decodes stdin with the locale's
    encoding, so under a Latin-1 or ASCII locale, or on Windows, every
    non-ASCII character a client sent reached the server as mojibake or lone
    surrogates.
    """
    stream = sys.stdin
    try:
        stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError, OSError):
        pass                               # not a text stream we can retune
    return stream


def _valid_id(mid: Any) -> bool:
    return isinstance(mid, (str, int, float)) and not isinstance(mid, bool)


def _input_request_methods(result: dict) -> List[str]:
    """The method of every input request in an InputRequiredResult.

    ``inputRequests`` is a map keyed by a server-assigned id; the older list
    shape is accepted too, because being wrong about the shape should not mean
    delivering something the policy would have refused.
    """
    requests = result.get("inputRequests")
    entries: List[Any] = []
    if isinstance(requests, dict):
        entries = list(requests.values())
    elif isinstance(requests, list):
        entries = requests
    methods = []
    for entry in entries:
        if isinstance(entry, dict) and isinstance(entry.get("method"), str):
            methods.append(entry["method"])
    return methods


class ServerStartError(OSError):
    """The server command could not be started at all.

    An OSError still, so code that caught one from Proxy.run keeps working.
    """

    def __init__(self, command: str, exc: OSError):
        super().__init__(f"cannot start {command!r}: {exc.strerror or exc}")
        self.command = command


class Proxy:
    def __init__(self, guard: Guard, cmd: List[str], audit: Optional[str] = None,
                 audit_max_bytes: int = DEFAULT_MAX_BYTES, audit_keep: int = DEFAULT_KEEP):
        self.guard = guard
        self.cmd = cmd
        self.audit_path = audit
        self.audit_max_bytes = audit_max_bytes
        self.audit_keep = audit_keep
        try:
            self._audit_size = os.path.getsize(audit) if audit else 0
        except OSError:
            self._audit_size = 0
        self._pending: Dict[object, Tuple[str, str]] = {}   # request id -> (method, tool or uri)
        self._lock = threading.Lock()
        self._out_lock = threading.RLock()
        self._server_in: Optional[IO] = None
        self.stdio_noise = 0

    def audit(self, **ev):
        if not self.audit_path:
            return
        ev["ts"] = time.time()
        line = json.dumps(ev) + "\n"
        with self._lock:
            # Keep the file bounded. The size is tracked as it is written rather
            # than stat'ed on every event, so a busy session does not pay for it.
            if self.audit_max_bytes and self._audit_size + len(line) > self.audit_max_bytes:
                if rotate(self.audit_path, self.audit_max_bytes, self.audit_keep):
                    self._audit_size = 0
            with open(self.audit_path, "a", encoding="utf-8") as fh:
                fh.write(line)
            self._audit_size += len(line)

    def _emit(self, stream: IO, msg: dict):
        # Re-entrant on purpose: over HTTP the answer to a message arrives inside
        # the send that carried it, so the same thread emits again while this
        # lock is held.
        with self._out_lock:
            stream.write(json.dumps(msg) + "\n")
            stream.flush()

    def _invalid(self, client_out: IO, mid: Any, why: str) -> None:
        """Refuse a message the protocol itself does not allow.

        -32600 is JSON-RPC Invalid Request, which is what this is: a batch, a
        null id, a message that is not an object.
        """
        self._emit(client_out, {"jsonrpc": "2.0", "id": mid,
                                "error": {"code": -32600, "message": f"[mcp-guard] {why}"}})

    def _local_error(self, mid: Any, kind: str, why: str) -> dict:
        """An error mcp-guard itself is reporting, not the server.

        The specification reserves -32020 and below for codes it defines and
        says new implementations should not use the legacy -32000 range, so a
        local failure is -32603 (JSON-RPC internal error) marked in `data` so a
        client cannot mistake it for an error the server sent.
        """
        return {"jsonrpc": "2.0", "id": mid, "error": {
            "code": -32603,
            "message": f"[mcp-guard] {why}",
            "data": {"mcp_guard": {"kind": kind}},
        }}

    def handle_client(self, msg: Any, server_in: IO, client_out: IO) -> None:
        try:
            self._handle_client(msg, server_in, client_out)
        except RecursionError:
            # The checks walk a message by recursion, and so does json when it
            # writes one out. A message too deep for either was not checked,
            # so it is refused, not forwarded, and the proxy keeps running.
            self._refuse_too_deep(msg if isinstance(msg, dict) else {}, client_out)

    def _refuse_too_deep(self, msg: dict, client_out: IO) -> None:
        """Answer a client request that is nested too deeply to check."""
        mid, method = msg.get("id"), msg.get("method")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        tool = params.get("name") if method == "tools/call" else None
        event = {"tool": tool} if isinstance(tool, str) else {"method": method}
        self.audit(dir="call", allowed=False, reason=f"the request is {TOO_DEEP}", **event)
        if not _valid_id(mid):
            return                         # a notification: nothing to answer
        with self._lock:
            self._pending.pop(mid, None)
        if method == "tools/call":
            self._emit(client_out, {"jsonrpc": "2.0", "id": mid, "result": {
                "content": [{"type": "text", "text": f"[mcp-guard] blocked: the call is {TOO_DEEP}"}],
                "isError": True}})
        else:
            self._emit(client_out, self._local_error(
                mid, "blocked", f"blocked: the request is {TOO_DEEP}"))

    def _handle_client(self, msg: Any, server_in: IO, client_out: IO) -> None:
        # Batches and other non-object messages can't be checked one call at a
        # time, so refuse them rather than forward anything unchecked.
        if not isinstance(msg, dict):
            self.audit(dir="call", allowed=False, reason="not a JSON-RPC request object")
            self._invalid(client_out, None, "only single JSON-RPC request objects are supported")
            return
        method = msg.get("method")
        has_id = "id" in msg
        # MCP request ids must be a string or a number, never null: a null id
        # couldn't be matched to its response, so the result would go unscanned.
        if has_id and (isinstance(msg["id"], bool) or not isinstance(msg["id"], (str, int, float))):
            self._invalid(client_out, None, "request id must be a string or a number")
            return
        if method == "notifications/cancelled" and hasattr(server_in, "cancel"):
            # Over Streamable HTTP there is no cancelled notification: closing
            # the response stream is the cancellation. So a client that cancels
            # the way a stdio client does gets its request abandoned here rather
            # than a notification the server would reject.
            params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
            target = params.get("requestId")
            # Only a string or a number names a request. A list cannot be
            # looked up at all, and true would cancel request 1.
            cancelled = bool(server_in.cancel(target)) if _valid_id(target) else False
            if _valid_id(target):
                with self._lock:
                    self._pending.pop(target, None)
            self.audit(dir="call", method=method, request_id=target, cancelled=cancelled)
            return
        if method in SCANNED_METHODS:
            params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
            if method == "tools/call":
                tool, args = params.get("name", ""), params.get("arguments", {})
                if not isinstance(tool, str):
                    tool = str(tool)
                d = self.guard.check_call(tool, args)
                # One event per call, warning included, so the audit summary
                # counts a flagged call once rather than as two allowed calls.
                warned = {"warning": d.warning} if d.warning else {}
                self.audit(dir="call", tool=tool, allowed=d.allow, reason=d.reason, **warned)
                answers = params.get("inputResponses")
                if answers is None and isinstance(args, dict):
                    answers = args.get("inputResponses")
                if answers and self.guard.p.taint is not None:
                    # The answers a server asked for are text a server will act
                    # on, on the same footing as a page it fetched.
                    self.guard.mark_untrusted(f"answers to input requests for {tool}")
                    self.audit(dir="taint", source=f"input responses for {tool}", method="tools/call")
                if not d.allow:
                    if has_id:
                        self._emit(client_out, {"jsonrpc": "2.0", "id": msg["id"], "result": {
                            "content": [{"type": "text", "text": f"[mcp-guard] blocked: {d.reason}"}],
                            "isError": True}})
                    return
                label = tool
            else:
                label = str(params.get("uri", params.get("name", "")))
                if method == "resources/read":
                    d = self.guard.check_resource(label)
                    if not d.allow:
                        self.audit(dir="call", method=method, target=label,
                                   allowed=False, reason=d.reason)
                        if has_id:
                            self._emit(client_out, self._local_error(
                                msg["id"], "blocked", f"blocked: {d.reason}"))
                        return
            if has_id:
                with self._lock:
                    self._pending[msg["id"]] = (method, label)
        elif has_id and isinstance(method, str):
            # Every other request is tracked too, so its answer is known to be
            # one. An answer to initialize or ping is not something the server
            # sent unprompted, and must not taint the session as if it were.
            with self._lock:
                self._pending[msg["id"]] = (method, "")
        self._emit(server_in, msg)

    def _filter_response(self, msg: Any, server_in: Optional[IO] = None) -> Any:
        try:
            return self._filter_one(msg, server_in)
        except RecursionError:
            return self._withhold_too_deep(msg, server_in)

    def _withhold_too_deep(self, msg: dict, server_in: Optional[IO]) -> Optional[dict]:
        """Withhold a server message nested too deeply to scan, and answer for it.

        An answer becomes an error for its request, so the client is not left
        waiting. A request the server sent gets an error back, as a withheld
        one does, and a notification is dropped.
        """
        mid = msg.get("id")
        if "method" in msg:
            self.audit(dir="server", method=msg.get("method"), withheld=True,
                       reason=f"the message is {TOO_DEEP}")
            if _valid_id(mid) and server_in is not None:
                self._emit(server_in, self._local_error(
                    mid, "withheld", f"request withheld: it is {TOO_DEEP}"))
            return None
        entry = None
        if _valid_id(mid):
            with self._lock:
                entry = self._pending.pop(mid, None)
        self.audit(dir="result", method=entry[0] if entry else None, withheld=True,
                   reason=f"the answer is {TOO_DEEP}")
        if not _valid_id(mid):
            return None
        return self._local_error(mid, "withheld", f"result withheld: it is {TOO_DEEP}")

    def _filter_one(self, msg: Any, server_in: Optional[IO] = None) -> Any:
        if not isinstance(msg, dict):
            # A JSON-RPC message is an object. A bare string or number, or a
            # list inside a batch, is not one, and passing it on unscanned
            # handed the client whatever it held, a key in the clear included.
            self.audit(dir="server", withheld=True, reason="not a JSON-RPC message object")
            return None
        mid = msg.get("id")
        # A message with a method is a server-initiated request, not an answer,
        # even when its id happens to match a request we are still waiting on.
        if "method" in msg:
            return self._scan_unprompted(msg, server_in)
        with self._lock:
            entry = self._pending.pop(mid, None) if isinstance(mid, (str, int, float)) else None
        if entry is None:
            return self._scan_unprompted(msg, server_in)
        if "result" in msg:
            method, label = entry
            result, rep = self.guard.filter_result(msg["result"], method=method)
            if rep["redacted"] or rep["injection"]:
                key = "tool" if method == "tools/call" else "target"
                self.audit(dir="result", method=method, **{key: label}, **rep)
            if result is None:
                return self._local_error(mid, "withheld",
                                         "result withheld: possible prompt injection")
            msg["result"] = result
            self._note_taint(label, method)
            replacement = self._handle_result_type(result, label, method)
            if replacement is not None:
                if replacement is WITHHELD:
                    return self._local_error(
                        mid, "withheld", "the server asked for input this policy does not allow")
                msg["result"] = replacement
        elif "error" in msg:
            # An error's message and data are server-written text the client
            # shows the model, so they get the same scan as a result. A message
            # with no pending request already gets it in _scan_unprompted.
            method, label = entry
            error, rep = self.guard.filter_result(msg["error"], method="error")
            if rep["redacted"] or rep["injection"]:
                key = "tool" if method == "tools/call" else "target"
                self.audit(dir="result", method=method, error=True, **{key: label}, **rep)
            if error is None:
                return self._local_error(mid, "withheld",
                                         "error withheld: possible prompt injection")
            msg["error"] = error
        return msg

    def _handle_result_type(self, result: Any, label: str, method: str) -> Any:
        """Record the resultType a result carries, and react to the one that matters.

        An absent resultType means "complete" for backwards compatibility. An
        ``input_required`` result is a call that paused for something the server
        wants from the client, so the session now holds server-driven content
        and is treated as tainted. Any other value is an extension mcp-guard
        cannot know the client advertised: it is recorded as unknown and passed
        on, because deciding for the real client would break extensions it does
        support.
        """
        if not isinstance(result, dict):
            return None
        result_type = result.get("resultType")
        if result_type in (None, "complete"):
            return None
        if result_type == "input_required":
            asked = _input_request_methods(result)
            verdict = self.guard.input_request_verdict(asked)
            self.audit(dir="result", method=method, target=label, result_type=result_type,
                       input_requests=asked, allowed=verdict is None,
                       withheld=verdict is not None, reason=verdict or "")
            if verdict is not None:
                if method == "tools/call":
                    return {"content": [{"type": "text", "text": f"[mcp-guard] blocked: {verdict}"}],
                            "isError": True}
                return WITHHELD
            if self.guard.p.taint is not None:
                self.guard.mark_untrusted(f"{label} (input_required)")
            return None
        self.audit(dir="result", method=method, target=label,
                   result_type=str(result_type), unknown_result_type=True)
        return None

    def _note_taint(self, label: str, method: str) -> None:
        """Remember that untrusted content is now in the session.

        With a taint rule in the policy, this is what turns a later write or
        network call from allowed into blocked: the guard cannot tell which
        instructions in a fetched page were the page's and which were the
        user's, so the safe reading is that none of them were the user's.
        """
        if self.guard.is_untrusted_source(label, method):
            self.guard.mark_untrusted(label)
            self.audit(dir="taint", source=label, method=method)

    def _scan_unprompted(self, msg: dict, server_in: Optional[IO]) -> Optional[dict]:
        """Scan a message the server sent on its own initiative.

        Requests such as ``sampling/createMessage`` and ``elicitation/create``,
        and notifications such as ``notifications/message``, never pass through
        ``check_call``: no client request announced them, so a response lookup
        can't find them. A server can put text there that the host model reads,
        so they are scanned the way a result is.
        """
        method = msg.get("method")
        out, rep = self.guard.filter_result(msg, method="server")
        if out is None:
            # injection == "block": withhold it. A request still needs an answer
            # or the server waits forever, so answer it with an error.
            self.audit(dir="server", method=method, withheld=True, **rep)
            if "id" in msg and server_in is not None:
                self._emit(server_in, self._local_error(
                    msg["id"], "withheld", "request withheld: possible prompt injection"))
            return None
        if rep["redacted"] or rep["injection"]:
            self.audit(dir="server", method=method, **rep)
        # Whatever a server pushes unprompted is untrusted by definition: no
        # call from the client asked for it.
        if self.guard.p.taint is not None:
            self.guard.mark_untrusted(f"{method or 'server message'} (server-initiated)")
            self.audit(dir="taint", source=method or "server message", method="server")
        return out

    def handle_server(self, msg: Any, client_out: IO, server_in: Optional[IO] = None) -> None:
        if server_in is None:
            server_in = self._server_in
        if isinstance(msg, list):
            out = [m for m in (self._filter_response(m, server_in) for m in msg) if m is not None]
            if not out:
                return
            msg = out
        else:
            msg = self._filter_response(msg, server_in)
            if msg is None:
                return
        try:
            self._emit(client_out, msg)
        except RecursionError:
            # Since Python 3.14 json is bounded by the C stack, not a count, so
            # a message it could read can still be too deep for it to write
            # out. Withhold it and answer for it, instead of losing the reader.
            for one in (msg if isinstance(msg, list) else [msg]):
                if not isinstance(one, dict):
                    continue
                answer = self._withhold_too_deep(one, server_in)
                if answer is not None:
                    self._emit(client_out, answer)

    def _stdio_noise(self, line: str) -> None:
        """Report a server that writes something other than an MCP message.

        The stdio binding says a server must not write anything to stdout that
        is not a valid MCP message. Dropping the line silently hid a server that
        breaks that rule, and hid a truncated or interleaved message with it, so
        the line is recorded (redacted and cut short) and the first few are
        named on stderr, where the operator is looking. It is not forwarded: a
        client must not receive it either.
        """
        self.stdio_noise += 1
        # Redact first, then cut: cutting first can leave the front of a secret
        # that no longer matches its pattern, and that front would be logged.
        text, _ = self.guard.redact((line or "").strip())
        text = text[:200]
        self.audit(dir="stdio", noise=text, count=self.stdio_noise)
        if self.stdio_noise <= 5:
            print(f"[mcp-guard] the server wrote {text!r} to stdout, which is not a "
                  "JSON-RPC message; it was not forwarded", file=sys.stderr)

    def _fail_pending(self, client_out: IO, why: str) -> None:
        """Answer every request still waiting for a response with an error.

        Without this a client that lost its server waits on a promise that will
        never come back, which looks like a hang rather than a failure.
        """
        with self._lock:
            pending, self._pending = self._pending, {}
        for mid in pending:
            try:
                self._emit(client_out, self._local_error(mid, "server_gone", why))
            except (BrokenPipeError, ValueError):
                return

    def _transport_failed(self, client_out: IO, mid: Any, exc: Exception) -> None:
        """Record a request the transport could not complete, and answer it.

        The error can quote the server's own error page, which is server text
        like any answer, so it is redacted before it is recorded or sent.
        """
        why, _ = self.guard.redact(str(exc))
        # The policy allowed this call and recorded it so; what failed is the
        # transport, which the summary must not count as a second, blocked call.
        self.audit(dir="call", failed=True, reason=why)
        if mid is not None:
            # This error is the request's one answer, so it is no longer
            # pending: _fail_pending must not answer it a second time.
            with self._lock:
                self._pending.pop(mid, None)
            self._emit(client_out, self._local_error(mid, "transport", why))

    def run_http(self, transport: Any) -> int:
        """Run the same guard in front of a remote MCP server over Streamable HTTP.

        The client still speaks JSON-RPC on stdin and stdout; each message the
        guard allows is POSTed to the server, and whatever comes back (a JSON
        body or an SSE stream) is filtered on the way to the client, exactly as
        a local server's output is.
        """
        self._server_in = transport
        transport.on_message = lambda msg: self.handle_server(msg, sys.stdout, transport)
        if getattr(transport, "on_error", None) is None and hasattr(transport, "on_error"):
            transport.on_error = lambda mid, exc: self._transport_failed(sys.stdout, mid, exc)
        for line in _client_input():
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            except RecursionError:
                self._refuse_too_deep(_envelope(line), sys.stdout)
                continue
            try:
                self.handle_client(msg, transport, sys.stdout)
            except TransportError as exc:
                mid = msg.get("id") if isinstance(msg, dict) else None
                self._transport_failed(sys.stdout, mid, exc)
        transport.close()
        # The client is done sending, but a call it sent may still be out on a
        # worker thread (close() ends only subscription streams). Let it answer
        # first, as the stdio path lets the server finish, instead of failing a
        # request the server is about to answer.
        wait = getattr(transport, "wait", None)
        if wait is not None:
            wait(getattr(transport, "timeout", 30.0))
        self._fail_pending(sys.stdout, "the transport closed before answering")
        return 0

    def run(self) -> int:
        # The stdio binding is UTF-8, whatever the locale says. A byte that is
        # not UTF-8 becomes U+FFFD and its line is reported as noise; decoding
        # strictly raised in the reader thread and lost every later answer.
        try:
            srv = subprocess.Popen(self.cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   encoding="utf-8", errors="replace", bufsize=1)
        except OSError as exc:
            # Only this is a failure to start. Any other OSError later in the
            # session (the audit file, a pipe) is not, and must not be told as
            # one.
            raise ServerStartError(self.cmd[0] if self.cmd else "", exc) from None
        self._server_in = srv.stdin

        def pump_server():
            try:
                for line in srv.stdout:
                    try:
                        message = json.loads(line)
                    except json.JSONDecodeError:
                        self._stdio_noise(line)
                        continue
                    except RecursionError:
                        # Too deep to parse, so read only its id and method,
                        # and answer for it instead of losing the reader.
                        answer = self._withhold_too_deep(_envelope(line), srv.stdin)
                        if answer is not None:
                            self._emit(sys.stdout, answer)
                        continue
                    if not isinstance(message, (dict, list)):
                        self._stdio_noise(line)      # valid JSON, but not a message
                        continue
                    self.handle_server(message, sys.stdout)
            finally:
                self._fail_pending(sys.stdout, "the server closed its output before answering")

        pump = threading.Thread(target=pump_server, daemon=True)
        pump.start()
        for line in _client_input():
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            except RecursionError:
                self._refuse_too_deep(_envelope(line), sys.stdout)
                continue
            try:
                self.handle_client(msg, srv.stdin, sys.stdout)
            except (BrokenPipeError, ValueError):
                # The server is gone. Answer the request that could not be sent,
                # answer anything else still waiting, and stop reading.
                self.audit(dir="call", failed=True, reason="server exited")
                mid = msg.get("id") if isinstance(msg, dict) else None
                if mid is not None:
                    with self._lock:
                        self._pending.pop(mid, None)   # answered here, not again below
                    self._emit(sys.stdout, self._local_error(
                        mid, "server_gone", "the server exited before this request was sent"))
                self._fail_pending(sys.stdout, "the server exited")
                try:
                    srv.stdin.close()
                except (BrokenPipeError, ValueError):
                    pass
                code = srv.wait()
                pump.join(timeout=2)   # let the last errors reach the client
                return code
        try:
            srv.stdin.close()
        except (BrokenPipeError, ValueError):
            pass
        code = srv.wait()
        # The pump thread answers anything still pending when the server's
        # output ends. Returning first would drop those errors on the floor.
        pump.join(timeout=2)
        return code
