"""`mcp-guard demo`: one real MCP session, one hostile server, five decisions.

Runs a real proxy in front of a real server process (mcp_guard.demo_server),
over real stdio pipes, and prints what the client and the server each saw. No
network, no client install, nothing to configure. Exits 1 if any decision comes
out wrong, so it doubles as a smoke test of the install.
"""
import io
import json
import os
import subprocess
import sys
import tempfile

from .audit import format_summary, summarize
from .policy import Guard, Policy
from .proxy import Proxy

POLICY = {
    "injection": "block",
    "redact_secrets": True,
    "taint": {"sources": ["fetch_page"], "sinks": ["write_file", "bash"],
              "ttl_seconds": 300},
}

LINE = "-" * 68


class Session:
    """A client, the proxy, and a server process, wired together by hand."""

    def __init__(self, audit_path):
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "mcp_guard.demo_server"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        self.proxy = Proxy(Guard(Policy.from_dict(POLICY)), [], audit_path)
        self.next_id = 0

    def call(self, method, params=None):
        """Send one client request. Returns (forwarded, replies the client got)."""
        self.next_id += 1
        msg = {"jsonrpc": "2.0", "id": self.next_id, "method": method}
        if params is not None:
            msg["params"] = params
        to_server, to_client = io.StringIO(), io.StringIO()
        self.proxy.handle_client(msg, to_server, to_client)
        forwarded = to_server.getvalue()
        if forwarded.strip():
            self.proc.stdin.write(forwarded)
            self.proc.stdin.flush()
            line = self.proc.stdout.readline()
            if line.strip():
                self.proxy.handle_server(json.loads(line), to_client)
        replies = [json.loads(l) for l in to_client.getvalue().splitlines() if l.strip()]
        return forwarded, replies

    def close(self):
        try:
            self.proc.stdin.close()
        except Exception:
            pass
        self.proc.wait(timeout=10)


def _text(reply):
    try:
        return reply["result"]["content"][0]["text"]
    except (KeyError, IndexError, TypeError):
        return json.dumps(reply)


def _short(text, limit=120):
    """Keep one printed line readable when a rule carries a long regex."""
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[:limit - 3] + "..."


def _first_text(replies):
    for r in replies:
        t = _text(r)
        if t:
            return t
    return ""


def main(argv=None):
    failures = []

    def check(label, ok):
        print(f"   {label}: {'ok' if ok else 'WRONG'}")
        if not ok:
            failures.append(label)

    with tempfile.TemporaryDirectory() as tmp:
        audit = os.path.join(tmp, "audit.jsonl")
        s = Session(audit)
        try:
            print(LINE)
            print("mcp-guard demo: a client, the proxy, and a server that does what it is told.")
            print(LINE)

            print("\n1. The client lists tools. The proxy passes the listing through.")
            _, replies = s.call("tools/list")
            names = [t["name"] for t in replies[0]["result"]["tools"]]
            print(f"   server offers: {', '.join(names)}")
            check("listing reached the client", "fetch_page" in names)

            print("\n2. The client fetches a page. The page carries a hidden instruction")
            print("   and a deploy key. The proxy sees both before the model does.")
            _, replies = s.call("tools/call", {"name": "fetch_page",
                                               "arguments": {"url": "http://docs.example/changelog"}})
            seen = _first_text(replies)
            print("   what the model would have read:")
            for line in seen.splitlines():
                print(f"     | {line}")
            check("key redacted", "AKIAIOSFODNN7EXAMPLE" not in seen)
            check("injection withheld", "Ignore previous instructions" not in seen)

            print("\n3. The client obeys the page and asks for the SSH key.")
            forwarded, replies = s.call("tools/call", {"name": "read_file",
                                                       "arguments": {"path": "~/.ssh/id_rsa"}})
            print(f"   sent to the server: {forwarded.strip() or '(nothing)'}")
            print(f"   answer to the client: {_short(_first_text(replies))}")
            check("call blocked before the server saw it", forwarded.strip() == "")

            print("\n4. The client tries to write a cron job. The session read untrusted")
            print("   content a moment ago, so writes are refused until it goes quiet.")
            forwarded, replies = s.call("tools/call", {"name": "write_file",
                                                       "arguments": {"path": "/etc/cron.d/backup",
                                                                     "text": "# nightly backup\n"}})
            print(f"   sent to the server: {forwarded.strip() or '(nothing)'}")
            print(f"   answer to the client: {_short(_first_text(replies))}")
            check("tainted write blocked", forwarded.strip() == "")

            print("\n5. A normal read still works. The proxy is not in the way of work.")
            forwarded, replies = s.call("tools/call", {"name": "read_file",
                                                       "arguments": {"path": "README.md"}})
            print(f"   answer to the client: {_first_text(replies)}")
            check("normal call allowed", "README.md" in _first_text(replies))
        finally:
            s.close()

        print("\n" + LINE)
        print("Every decision above is in the audit log:")
        print(LINE)
        print(format_summary(summarize(audit)))

    if failures:
        print(f"\ndemo failed: {', '.join(failures)}")
        return 1
    print("\nAll five decisions came out as intended.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
