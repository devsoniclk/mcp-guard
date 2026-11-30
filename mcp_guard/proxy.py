"""stdio JSON-RPC proxy: client <-> mcp-guard <-> MCP server subprocess."""
import json
import subprocess
import sys
import threading
import time
from typing import IO, Dict, List, Optional

from .policy import Guard


class Proxy:
    def __init__(self, guard: Guard, cmd: List[str], audit: Optional[str] = None):
        self.guard = guard
        self.cmd = cmd
        self.audit_path = audit
        self._pending: Dict[object, str] = {}   # request id -> tool name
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

    def handle_client(self, msg: dict, server_in: IO, client_out: IO) -> None:
        if msg.get("method") == "tools/call":
            params = msg.get("params") or {}
            tool, args = params.get("name", ""), params.get("arguments", {})
            d = self.guard.check_call(tool, args)
            self.audit(dir="call", tool=tool, allowed=d.allow, reason=d.reason)
            if not d.allow:
                if "id" in msg:
                    self._emit(client_out, {"jsonrpc": "2.0", "id": msg["id"], "result": {
                        "content": [{"type": "text", "text": f"[mcp-guard] blocked: {d.reason}"}],
                        "isError": True}})
                return
            if "id" in msg:
                with self._lock:
                    self._pending[msg["id"]] = tool
        self._emit(server_in, msg)

    def handle_server(self, msg: dict, client_out: IO) -> None:
        mid = msg.get("id")
        with self._lock:
            tool = self._pending.pop(mid, None) if mid is not None else None
        if tool is not None and "result" in msg:
            msg["result"], rep = self.guard.filter_result(msg["result"])
            if rep["redacted"] or rep["injection"]:
                self.audit(dir="result", tool=tool, **rep)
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
