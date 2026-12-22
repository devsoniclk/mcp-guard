"""Streamable HTTP transport for remote MCP servers.

An MCP server reached over HTTP takes one JSON-RPC message per POST to a single
endpoint and answers either with a JSON body or with an SSE stream that carries
the message (and anything the server sends on its own). Session state rides in
an ``Mcp-Session-Id`` header that the server sets and the client echoes back.

This is a stdio-to-HTTP bridge: the client still talks to mcp-guard over stdin
and stdout, so every message passes through the same guard as a local server.
Standard library only, like the rest of mcp-guard.
"""
import base64
import http.client
import json
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

# The revision this transport speaks unless told otherwise. Every POST carries
# it, and the value must match the one in the request body's _meta.
CURRENT_PROTOCOL_VERSION = "2026-07-28"

# Requests that name something, and so carry Mcp-Name.
NAMED_METHODS = ("tools/call", "resources/read", "prompts/get")

# Requests whose answer is a stream that stays open, not a single reply.
STREAMING_METHODS = ("subscriptions/listen",)

# A header value outside visible ASCII, padded with whitespace, or already
# shaped like the sentinel, travels Base64-encoded.
_SENTINEL_PREFIX = "=?base64?"
_SENTINEL_SUFFIX = "?="


def header_value(value: Any) -> str:
    """Render a value for an Mcp-* header the way the specification requires."""
    text = str(value)
    safe = (bool(text) and text == text.strip()
            and all(0x21 <= ord(ch) <= 0x7E or ch in " \t" for ch in text))
    if safe and not (text.startswith(_SENTINEL_PREFIX) and text.endswith(_SENTINEL_SUFFIX)):
        return text
    return _SENTINEL_PREFIX + base64.b64encode(text.encode("utf-8")).decode("ascii") + _SENTINEL_SUFFIX


class TransportError(RuntimeError):
    """The remote server could not be reached, or answered nothing usable."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse to follow a redirect, so the 3xx is raised as an HTTPError.

    urllib follows 301, 302 and 303 for a POST by sending a GET, without the
    body, to wherever Location says, with every header the request had. An
    Authorization header went to another host that way, over plain HTTP too,
    and that host's answer was taken as the server's.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HttpTransport:
    def __init__(self, url: str, headers: Optional[Dict[str, str]] = None,
                 timeout: float = 30.0,
                 on_message: Optional[Callable[[Any], None]] = None,
                 protocol_version: str = CURRENT_PROTOCOL_VERSION,
                 concurrent: bool = False,
                 on_error: Optional[Callable[[Any, Exception], None]] = None,
                 strict_headers: bool = False):
        self.url = url
        self.headers = dict(headers or {})
        self.timeout = timeout
        self.on_message = on_message
        self.protocol_version = protocol_version
        # Requests are answered on a worker thread when this is on, which is what
        # makes cancellation possible: the client loop has to stay free to read
        # the next message while a request is out.
        self.concurrent = concurrent
        self.on_error = on_error
        # Refuse a call for a tool whose schema this transport never saw, rather
        # than sending it without the Mcp-Param-* headers its annotations may
        # require. Off by default: letting the server enforce its own contract
        # is easier to audit than a proxy that quietly fetches schemas.
        self.strict_headers = strict_headers
        self._listed_tools: set = set()
        self.session_id: Optional[str] = None
        self.sent = 0
        self._buffer: List[str] = []
        # request id -> method, so a result can be understood in context.
        self._pending_methods: Dict[Any, str] = {}
        # tool name -> [(property path, header name)] from x-mcp-header.
        self._tool_headers: Dict[str, List[Tuple[Tuple[str, ...], str]]] = {}
        # Open notification streams, so close() can end them.
        self._streams: List[Any] = []
        self._stream_lock = threading.Lock()
        # Requests in flight, so a cancellation can end one. Streamable HTTP
        # has no cancelled notification: closing the response stream is the
        # cancellation, and that is what this map makes possible.
        self._inflight: Dict[Any, Any] = {}
        self._cancelled: set = set()
        self._start_lock = threading.Lock()
        self._workers: List[threading.Thread] = []
        self._opener = urllib.request.build_opener(_NoRedirect)

    # -- the file-like side the proxy writes to -----------------------------
    # The proxy treats whatever it forwards to as a stream, so this accepts a
    # JSON line, buffers it, and sends it on flush. That keeps one code path for
    # stdio and HTTP on the client side of the guard.
    def write(self, text: str) -> int:
        self._buffer.append(text)
        return len(text)

    def flush(self) -> None:
        if not self._buffer:
            return
        raw = "".join(self._buffer)
        self._buffer.clear()
        for line in raw.splitlines():
            if line.strip():
                self.send(json.loads(line))

    def wait(self, timeout: float) -> None:
        """Give requests still out on worker threads up to *timeout* to finish.

        Each one ends with an answer, an error or its own request timeout, so
        the bound is a backstop rather than a guess at how slow a server is.
        """
        deadline = time.monotonic() + max(0.0, timeout)
        for worker in list(self._workers):
            worker.join(max(0.0, deadline - time.monotonic()))

    def close(self) -> None:
        self._buffer.clear()
        with self._stream_lock:
            streams, self._streams = self._streams, []
        for response in streams:
            try:
                response.close()
            except OSError:
                pass

    # -- the wire -----------------------------------------------------------
    def request_headers(self, msg: Any) -> Dict[str, str]:
        """The metadata headers this message must carry.

        The version comes from the body when the client sent one, so the header
        and the body cannot disagree, and falls back to the configured version
        when a stdio client has no _meta of its own.
        """
        headers = {
            "content-type": "application/json",
            "accept": "application/json, text/event-stream",
        }
        method = msg.get("method")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        body_version = None
        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
        if isinstance(meta, dict):
            body_version = meta.get("io.modelcontextprotocol/protocolVersion")
        headers["MCP-Protocol-Version"] = str(body_version or self.protocol_version)
        if isinstance(method, str):
            headers["Mcp-Method"] = header_value(method)
            if method in NAMED_METHODS:
                name = params.get("name", params.get("uri", ""))
                if name not in (None, ""):
                    headers["Mcp-Name"] = header_value(name)
                if method == "tools/call":
                    headers.update(self._param_headers(str(params.get("name", "")),
                                                       params.get("arguments")))
        if self.session_id:
            headers["mcp-session-id"] = self.session_id
        headers.update(self.headers)      # an explicit --header wins
        return headers

    def _param_headers(self, tool: str, arguments: Any) -> Dict[str, str]:
        """Mcp-Param-* for the arguments a tool's schema asked to have mirrored."""
        out: Dict[str, str] = {}
        if not isinstance(arguments, dict):
            return out
        for path, header in self._tool_headers.get(tool, []):
            value: Any = arguments
            for step in path:
                if not isinstance(value, dict) or step not in value:
                    value = None
                    break
                value = value[step]
            if value is not None:
                out["Mcp-Param-" + header] = header_value(value)
        return out

    def note_tool_listing(self, result: Any) -> None:
        """Remember x-mcp-header annotations so a later call can mirror them."""
        tools = result.get("tools") if isinstance(result, dict) else None
        if not isinstance(tools, list):
            return
        for tool in tools:
            if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                continue
            schema = tool.get("inputSchema")
            found = _header_annotations(schema)
            self._listed_tools.add(tool["name"])
            if found:
                self._tool_headers[tool["name"]] = found

    def send(self, msg: Any) -> None:
        headers = self.request_headers(msg)
        method = msg.get("method")
        if self.strict_headers and method == "tools/call":
            params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
            name = params.get("name")
            if isinstance(name, str) and name not in self._listed_tools:
                raise TransportError(
                    f"tool {name!r} was never listed, so the headers its schema asks for "
                    "are unknown; strict header mode refuses the call")
        if isinstance(method, str) and "id" in msg:
            self._pending_methods[msg["id"]] = method
            if self.concurrent:
                worker = threading.Thread(target=self._send_request, args=(msg, headers), daemon=True)
                self._workers.append(worker)
                worker.start()
                return
        self._post(msg, headers)

    def cancel(self, request_id: Any) -> bool:
        """Abandon a request in flight, the way this transport cancels one.

        Closing the response stream is the cancellation signal; the server sees
        the connection go away. Returns False when nothing was in flight.
        """
        with self._stream_lock:
            self._cancelled.add(request_id)
            response = self._inflight.pop(request_id, None)
        if response is None:
            return False
        try:
            response.close()
        except OSError:
            pass
        return True

    def _send_request(self, msg: Any, headers: Dict[str, str]) -> None:
        request_id = msg.get("id")
        try:
            self._post(msg, headers, request_id=request_id)
        except TransportError as exc:
            if request_id is not None and request_id in self._cancelled:
                self._cancelled.discard(request_id)
                return                     # the client gave up; it wants no error
            if self.on_error is not None:
                self.on_error(request_id, exc)
            else:
                raise

    def _post(self, msg: Any, headers: Dict[str, str], request_id: Any = None) -> None:
        method = msg.get("method")
        request = urllib.request.Request(
            self.url, data=json.dumps(msg).encode("utf-8"), headers=headers, method="POST"
        )
        self.sent += 1
        try:
            response = self._opener.open(request, timeout=self.timeout)
        except urllib.error.HTTPError as exc:
            if 300 <= exc.code < 400:
                raise TransportError(
                    f"HTTP {exc.code} from {self.url} redirects to "
                    f"{exc.headers.get('location') or 'nowhere'}; mcp-guard does not follow "
                    "redirects, so its headers never go to another address. If that "
                    "address is the server, give it as --url") from None
            detail = exc.read()[:400].decode("utf-8", "replace")
            raise TransportError(f"HTTP {exc.code} from {self.url}: {detail}") from None
        except urllib.error.URLError as exc:
            raise TransportError(f"cannot reach {self.url}: {exc.reason}") from None
        except (TimeoutError, OSError) as exc:
            raise TransportError(f"request to {self.url} failed: {exc}") from None
        except http.client.HTTPException as exc:
            # Not an OSError, so it used to escape: a reply that is not HTTP at
            # all (another service on the port) killed the worker and left the
            # request unanswered.
            raise TransportError(f"request to {self.url} failed: {type(exc).__name__}: "
                                 f"{str(exc).strip()}") from None

        session = response.headers.get("mcp-session-id")
        if session:
            self.session_id = session
        if request_id is not None:
            with self._stream_lock:
                if request_id in self._cancelled:
                    self._cancelled.discard(request_id)
                    try:
                        response.close()
                    except OSError:
                        pass
                    return
                self._inflight[request_id] = response
        if method in STREAMING_METHODS:
            # The answer is a stream that stays open for as long as the
            # subscription lasts. Reading it here would block every later
            # message on the connection, so it is read on its own thread.
            self._open_stream(response)
            return
        try:
            with response:
                ctype = (response.headers.get("content-type") or "").split(";")[0].strip().lower()
                if ctype == "text/event-stream":
                    self._read_sse(response)
                else:
                    body = response.read()
                    if body.strip():
                        # Not a stream: this body is the answer, so a body that
                        # is not JSON-RPC means the request has no answer at all.
                        self._deliver_payload(body.decode("utf-8", "replace"), stream=False)
        except (TimeoutError, OSError, http.client.HTTPException) as exc:
            # HTTPException covers a body cut short of its length or its last
            # chunk, which is what a server that dies mid answer leaves behind.
            if request_id is not None and request_id in self._cancelled:
                self._cancelled.discard(request_id)
                return                     # the client gave up; it wants no answer
            raise TransportError(f"reading the answer from {self.url} failed: "
                                 f"{type(exc).__name__}: {str(exc).strip()}") from None
        finally:
            if request_id is not None:
                with self._stream_lock:
                    self._inflight.pop(request_id, None)
        if isinstance(method, str) and "id" in msg and msg["id"] in self._pending_methods:
            # The answer to a request comes on its own response or nowhere, and
            # this transport cannot resume a stream, so a body or stream that
            # ended without it means the client would wait forever.
            if request_id is not None and request_id in self._cancelled:
                self._cancelled.discard(request_id)
                return
            self._pending_methods.pop(msg["id"], None)
            raise TransportError(f"{self.url} ended its answer to {method} without a response")

    def _open_stream(self, response) -> None:
        """Read a long-lived SSE response on its own thread."""
        with self._stream_lock:
            self._streams.append(response)

        def pump():
            try:
                self._read_sse(response)
            except (OSError, ValueError, http.client.HTTPException):
                pass                      # the stream was closed, which is how it ends
            finally:
                with self._stream_lock:
                    if response in self._streams:
                        self._streams.remove(response)
                try:
                    response.close()
                except OSError:
                    pass

        threading.Thread(target=pump, daemon=True).start()

    def _read_sse(self, response) -> None:
        data: List[str] = []
        for raw in response:
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            if not line:
                if data:
                    self._deliver_payload("\n".join(data))
                    data = []
                continue
            if line.startswith(":"):          # comment / keep-alive
                continue
            field, _, value = line.partition(":")
            if field == "data":
                data.append(value[1:] if value.startswith(" ") else value)
        if data:
            self._deliver_payload("\n".join(data))

    def _deliver_payload(self, text: str, stream: bool = True) -> None:
        try:
            message = json.loads(text)
        except RecursionError:
            # Too deeply nested for json to read, so it cannot be checked. A
            # frame on a stream is skipped, and a request whose answer it was
            # is failed when the stream ends; a body is the answer, so say so.
            if stream:
                return
            raise TransportError(f"the server answered {self.url} with a message "
                                 "nested too deeply to read") from None
        except json.JSONDecodeError:
            if stream:
                # Not every event on the stream is a JSON-RPC message; skip the
                # rest rather than fail a session over a stray frame.
                return
            # A plain answer that is not JSON-RPC is a broken server, and the
            # client would wait forever for a reply that is never coming. Raise
            # so the request is answered with an error that says what came back.
            preview = " ".join(text.split())[:120]
            raise TransportError(
                f"the server answered {self.url} with something that is not JSON-RPC: "
                f"{preview!r}")
        self._deliver(message)

    def _deliver(self, message: Any) -> None:
        if isinstance(message, dict):
            mid = message.get("id")
            method = self._pending_methods.pop(mid, None) if "id" in message else None
            if method == "tools/list" and "result" in message:
                try:
                    self.note_tool_listing(message["result"])
                except RecursionError:
                    pass                   # the proxy withholds a listing this deep
        if self.on_message is not None:
            self.on_message(message)


def _header_annotations(schema: Any, path: Tuple[str, ...] = ()) -> List[Tuple[Tuple[str, ...], str]]:
    """Every x-mcp-header in a tool schema, as (property path, header name).

    The specification only allows an annotation on a property reachable through
    "properties" keys alone, so that is the only place this looks.
    """
    found: List[Tuple[Tuple[str, ...], str]] = []
    if not isinstance(schema, dict):
        return found
    properties = schema.get("properties")
    if not isinstance(properties, dict):
        return found
    for name, subschema in properties.items():
        if not isinstance(subschema, dict):
            continue
        header = subschema.get("x-mcp-header")
        if isinstance(header, str) and header:
            found.append((path + (name,), header))
        found.extend(_header_annotations(subschema, path + (name,)))
    return found
