"""The demo is the first thing a stranger runs, so it is tested like a feature."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(__file__)


class DemoTests(unittest.TestCase):
    def test_demo_blocks_the_attack(self):
        out = subprocess.run([sys.executable, "-m", "mcp_guard.cli", "demo"],
                             capture_output=True, text=True, timeout=180)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        for needle in [
            "listing reached the client: ok",
            "key redacted: ok",
            "injection withheld: ok",
            "call blocked before the server saw it: ok",
            "tainted write blocked: ok",
            "normal call allowed: ok",
            "All five decisions came out as intended.",
        ]:
            self.assertIn(needle, out.stdout)

    def test_demo_is_not_a_server_command(self):
        out = subprocess.run([sys.executable, "-m", "mcp_guard.cli", "demo", "extra"],
                             capture_output=True, text=True, timeout=60)
        self.assertNotEqual(out.returncode, 0)


class StartFailureTests(unittest.TestCase):
    def test_missing_server_command_is_a_message_not_a_traceback(self):
        out = subprocess.run([sys.executable, "-m", "mcp_guard.cli", "--", "no-such-server-xyz"],
                             capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 2, out.stdout + out.stderr)
        self.assertIn("cannot start", out.stderr)
        self.assertIn("on PATH", out.stderr)
        self.assertNotIn("Traceback", out.stderr)

    def test_an_audit_log_that_cannot_be_written_is_named_not_blamed_on_the_server(self):
        # The first audit write raised FileNotFoundError, which the start
        # handler caught and reported as "cannot start" the server, which
        # had in fact started.
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        missing = os.path.join(tmp, "no-such-dir", "audit.jsonl")
        call = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": "read_file", "arguments": {"echo": "hi"}}})
        out = subprocess.run([sys.executable, "-m", "mcp_guard.cli", "--audit", missing, "--",
                              sys.executable, os.path.join(HERE, "fake_server.py")],
                             input=call + "\n", capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 2, out.stdout + out.stderr)
        self.assertIn("cannot write the audit log", out.stderr)
        self.assertIn(missing, out.stderr)
        self.assertNotIn("cannot start", out.stderr)
        self.assertNotIn("Traceback", out.stderr)

if __name__ == "__main__":
    unittest.main()
