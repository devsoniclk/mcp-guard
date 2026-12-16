"""stdio JSON-RPC proxy: client <-> mcp-guard <-> MCP server subprocess."""
import json
import subprocess
import sys
import threading
import time
from typing import IO, Any, Dict, List, Optional, Tuple

from .policy import Guard

# Requests whose results carry server-controlled text the model will read.
SCANNED_METHODS = ("tools/call", "resources/read", "prompts/get")


class Proxy:
    def __init__(self, guard: Guard, cmd: List[str], audit: Optional[str] = None):
        self.guard = guard
        self.cmd = cmd
        self.audit_path = audit
        self._pending: Dict[object, Tuple[str, str]] = {}   # request id -> (method, tool or uri)
        self._lock = threading.Lock()
        self._out_lock = threading.Lock()

    def audit(self, **ev):
        if not self.audit_path:
            return
        ev["ts"] = time.time()
        with self._lock, open(self.audit_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(ev) + "\n")

    def _emit(self, stream: IO, msg: dict):
        with self._out_lock:
            stream.write(json.dumps(msg) + "\n")
            stream.flush()

    def _invalid(self, client_out: IO, mid: Any, why: str) -> None:
        self._emit(client_out, {"jsonrpc": "2.0", "id": mid,
                                "error": {"code": -32600, "message": f"[mcp-guard] {why}"}})

    def handle_client(self, msg: Any, server_in: IO, client_out: IO) -> None:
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
        if method in SCANNED_METHODS:
            params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
            if method == "tools/call":
                tool, args = params.get("name", ""), params.get("arguments", {})
                if not isinstance(tool, str):
                    tool = str(tool)
                d = self.guard.check_call(tool, args)
                self.audit(dir="call", tool=tool, allowed=d.allow, reason=d.reason)
                if not d.allow:
                    if has_id:
                        self._emit(client_out, {"jsonrpc": "2.0", "id": msg["id"], "result": {
                            "content": [{"type": "text", "text": f"[mcp-guard] blocked: {d.reason}"}],
                            "isError": True}})
                    return
                label = tool
            else:
                label = str(params.get("uri", params.get("name", "")))
            if has_id:
                with self._lock:
                    self._pending[msg["id"]] = (method, label)
        self._emit(server_in, msg)

    def _filter_response(self, msg: Any) -> Any:
        if not isinstance(msg, dict):
            return msg
        mid = msg.get("id")
        with self._lock:
            entry = self._pending.pop(mid, None) if isinstance(mid, (str, int, float)) else None
        if entry is not None and "result" in msg:
            method, label = entry
            result, rep = self.guard.filter_result(msg["result"], method=method)
            if rep["redacted"] or rep["injection"]:
                key = "tool" if method == "tools/call" else "target"
                self.audit(dir="result", method=method, **{key: label}, **rep)
            if result is None:
                return {"jsonrpc": "2.0", "id": mid, "error": {
                    "code": -32001, "message": "[mcp-guard] result withheld: possible prompt injection"}}
            msg["result"] = result
        return msg

    def handle_server(self, msg: Any, client_out: IO) -> None:
        if isinstance(msg, list):
            msg = [self._filter_response(m) for m in msg]
        else:
            msg = self._filter_response(msg)
        self._emit(client_out, msg)

    def run(self) -> int:
        srv = subprocess.Popen(self.cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               text=True, bufsize=1)

        def pump_server():
            for line in srv.stdout:
                try:
                    self.handle_server(json.loads(line), sys.stdout)
                except json.JSONDecodeError:
                    pass

        threading.Thread(target=pump_server, daemon=True).start()
        for line in sys.stdin:
            if not line.strip():
                continue
            try:
                self.handle_client(json.loads(line), srv.stdin, sys.stdout)
            except json.JSONDecodeError:
                continue
        srv.stdin.close()
        return srv.wait()
