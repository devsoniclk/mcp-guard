"""Streamable HTTP transport for remote MCP servers.

An MCP server reached over HTTP takes one JSON-RPC message per POST to a single
endpoint and answers either with a JSON body or with an SSE stream that carries
the message (and anything the server sends on its own). Session state rides in
an ``Mcp-Session-Id`` header that the server sets and the client echoes back.

This is a stdio-to-HTTP bridge: the client still talks to mcp-guard over stdin
and stdout, so every message passes through the same guard as a local server.
Standard library only, like the rest of mcp-guard.
"""
import json
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional


class TransportError(RuntimeError):
    """The remote server could not be reached, or answered nothing usable."""


class HttpTransport:
    def __init__(self, url: str, headers: Optional[Dict[str, str]] = None,
                 timeout: float = 30.0,
                 on_message: Optional[Callable[[Any], None]] = None):
        self.url = url
        self.headers = dict(headers or {})
        self.timeout = timeout
        self.on_message = on_message
        self.session_id: Optional[str] = None
        self.sent = 0
        self._buffer: List[str] = []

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

    def close(self) -> None:
        self._buffer.clear()

    # -- the wire -----------------------------------------------------------
    def send(self, msg: Any) -> None:
        headers = {
            "content-type": "application/json",
            "accept": "application/json, text/event-stream",
        }
        headers.update(self.headers)
        if self.session_id:
            headers["mcp-session-id"] = self.session_id
        request = urllib.request.Request(
            self.url, data=json.dumps(msg).encode("utf-8"), headers=headers, method="POST"
        )
        self.sent += 1
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                session = response.headers.get("mcp-session-id")
                if session:
                    self.session_id = session
                ctype = (response.headers.get("content-type") or "").split(";")[0].strip().lower()
                if ctype == "text/event-stream":
                    self._read_sse(response)
                else:
                    body = response.read()
                    if body.strip():
                        self._deliver_payload(body.decode("utf-8", "replace"))
        except urllib.error.HTTPError as exc:
            detail = exc.read()[:400].decode("utf-8", "replace")
            raise TransportError(f"HTTP {exc.code} from {self.url}: {detail}") from None
        except urllib.error.URLError as exc:
            raise TransportError(f"cannot reach {self.url}: {exc.reason}") from None
        except (TimeoutError, OSError) as exc:
            raise TransportError(f"request to {self.url} failed: {exc}") from None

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

    def _deliver_payload(self, text: str) -> None:
        try:
            message = json.loads(text)
        except json.JSONDecodeError:
            # Not every event on the stream is a JSON-RPC message; skip the rest
            # rather than fail a session over a stray frame.
            return
        self._deliver(message)

    def _deliver(self, message: Any) -> None:
        if self.on_message is not None:
            self.on_message(message)
