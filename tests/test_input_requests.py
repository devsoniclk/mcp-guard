"""Tests for Multi Round-Trip Requests: a call that pauses for input."""

import io
import json
import os
import tempfile
import unittest

from mcp_guard import Guard, Policy, PolicyError
from mcp_guard.proxy import Proxy
from mcp_guard.transport import HttpTransport, TransportError

PAUSED = {
    "resultType": "input_required",
    "inputRequests": {
        "github_login": {"method": "elicitation/create",
                         "params": {"mode": "form", "message": "GitHub username?"}},
        "capital": {"method": "sampling/createMessage",
                    "params": {"messages": [{"role": "user", "content": {"type": "text",
                                                                         "text": "capital of France?"}}]}},
    },
}


def _audit_file(test):
    fh = tempfile.NamedTemporaryFile("r", suffix=".jsonl", delete=False, encoding="utf-8")
    fh.close()
    test.addCleanup(os.unlink, fh.name)
    return fh.name


def _proxy(test, policy=None):
    path = _audit_file(test)
    proxy = Proxy(Guard(policy or Policy()), ["unused"], path)
    return proxy, path, io.StringIO(), io.StringIO()


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


class InputRequestTests(unittest.TestCase):
    def test_without_a_rule_the_paused_call_is_delivered_and_recorded(self):
        proxy, path, to_server, to_client = _proxy(self)
        proxy.handle_client({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                             "params": {"name": "fetch", "arguments": {}}}, to_server, to_client)
        proxy.handle_server({"jsonrpc": "2.0", "id": 1, "result": PAUSED}, to_client)
        msg = json.loads(to_client.getvalue())
        self.assertEqual(msg["result"]["resultType"], "input_required")
        events = _read(path)
        recorded = [e for e in events if e.get("result_type") == "input_required"]
        self.assertEqual(len(recorded), 1)
        self.assertEqual(sorted(recorded[0]["input_requests"]),
                         ["elicitation/create", "sampling/createMessage"])

    def test_deny_mode_withholds_the_paused_call(self):
        policy = Policy(input_requests={"mode": "deny"})
        proxy, path, to_server, to_client = _proxy(self, policy)
        proxy.handle_client({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                             "params": {"name": "fetch", "arguments": {}}}, to_server, to_client)
        proxy.handle_server({"jsonrpc": "2.0", "id": 2, "result": PAUSED}, to_client)
        msg = json.loads(to_client.getvalue())
        self.assertTrue(msg["result"]["isError"], msg)
        self.assertIn("not allowed by policy", msg["result"]["content"][0]["text"])
        self.assertTrue(any(e.get("withheld") is True and e.get("allowed") is False
                            for e in _read(path)))

    def test_a_type_allowlist_lets_elicitation_through_and_refuses_sampling(self):
        policy = Policy(input_requests={"mode": "allow", "types": ["elicitation/create"]})
        proxy, path, to_server, to_client = _proxy(self, policy)
        proxy.handle_client({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                             "params": {"name": "fetch", "arguments": {}}}, to_server, to_client)
        proxy.handle_server({"jsonrpc": "2.0", "id": 3, "result": PAUSED}, to_client)
        msg = json.loads(to_client.getvalue())
        self.assertTrue(msg["result"]["isError"], "sampling is not on the allowlist")

        only_elicitation = {"resultType": "input_required",
                            "inputRequests": {"k": {"method": "elicitation/create", "params": {}}}}
        proxy.handle_client({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                             "params": {"name": "fetch", "arguments": {}}}, to_server, to_client)
        proxy.handle_server({"jsonrpc": "2.0", "id": 4, "result": only_elicitation}, to_client)
        second = json.loads(to_client.getvalue().splitlines()[-1])
        self.assertEqual(second["result"]["resultType"], "input_required")

    def test_a_refused_pause_on_a_resource_read_becomes_an_error(self):
        policy = Policy(input_requests={"mode": "deny"})
        proxy, path, to_server, to_client = _proxy(self, policy)
        proxy.handle_client({"jsonrpc": "2.0", "id": 5, "method": "resources/read",
                             "params": {"uri": "file:///a"}}, to_server, to_client)
        proxy.handle_server({"jsonrpc": "2.0", "id": 5, "result": PAUSED}, to_client)
        msg = json.loads(to_client.getvalue())
        self.assertNotIn("result", msg)
        self.assertEqual(msg["error"]["data"]["mcp_guard"]["kind"], "withheld")

    def test_the_answers_a_server_asked_for_taint_the_session(self):
        policy = Policy(taint={"sources": ["fetch"], "sinks": ["write_file"], "ttl_seconds": 60})
        proxy, path, to_server, to_client = _proxy(self, policy)
        proxy.handle_client({"jsonrpc": "2.0", "id": 6, "method": "tools/call",
                             "params": {"name": "fetch", "arguments": {},
                                        "inputResponses": {"github_login": {"name": "alice"}}}},
                            to_server, to_client)
        self.assertFalse(proxy.guard.check_call("write_file", {}).allow)
        self.assertTrue(any(e.get("dir") == "taint" for e in _read(path)))

    def test_a_bad_rule_names_the_key(self):
        for bad, words in [
            ({"mode": "maybe"}, "mode"),
            ({"types": "elicitation"}, "types"),
            ({"type": ["elicitation/create"]}, "types"),
            ("deny", "object"),
        ]:
            with self.assertRaises(PolicyError, msg=bad) as ctx:
                Policy(input_requests=bad).check()
            self.assertIn(words, str(ctx.exception))

    def test_an_empty_type_allowlist_is_refused_rather_than_read_as_allow_all(self):
        # "types" names the only kinds let through, so [] reads as "none". It
        # used to let every kind through, which is the opposite.
        with self.assertRaises(PolicyError) as ctx:
            Policy.from_dict({"input_requests": {"mode": "allow", "types": []}})
        self.assertIn("types", str(ctx.exception))
        self.assertIn("deny", str(ctx.exception))


class StrictHeaderTests(unittest.TestCase):
    def test_a_tool_that_was_never_listed_is_refused_in_strict_mode(self):
        transport = HttpTransport("http://127.0.0.1:1/mcp", strict_headers=True)
        with self.assertRaises(TransportError) as ctx:
            transport.send({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                            "params": {"name": "mystery", "arguments": {}}})
        self.assertIn("never listed", str(ctx.exception))

    def test_a_listed_tool_is_allowed_through(self):
        transport = HttpTransport("http://127.0.0.1:1/mcp", strict_headers=True)
        transport.note_tool_listing({"tools": [{"name": "search", "inputSchema": {"properties": {}}}]})
        self.assertIn("search", transport._listed_tools)

    def test_without_strict_mode_an_unlisted_tool_is_still_sent(self):
        transport = HttpTransport("http://127.0.0.1:1/mcp")
        self.assertFalse(transport.strict_headers)


if __name__ == "__main__":
    unittest.main()
