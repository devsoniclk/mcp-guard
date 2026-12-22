"""Tests for taint tracking: untrusted content in, write and network tools out."""

import io
import json
import os
import tempfile
import unittest

from mcp_guard import Guard, Policy, PolicyError
from mcp_guard.proxy import Proxy

TAINT = {"sources": ["fetch", "resources/read"],
         "sinks": ["write_file", "bash"],
         "ttl_seconds": 60}


def guard(**taint):
    rule = dict(TAINT)
    rule.update(taint)
    return Guard(Policy(taint=rule))


class TaintPolicyTests(unittest.TestCase):
    def test_taint_is_off_unless_asked_for(self):
        g = Guard(Policy())
        g.mark_untrusted("fetch")
        self.assertTrue(g.check_call("write_file", {}).allow)

    def test_an_empty_taint_block_turns_the_rule_on_with_its_defaults(self):
        # "taint": {} is the shortest way to ask for the rule, and every key in
        # it has a default. It used to be read as no rule at all.
        g = Guard(Policy.from_dict({"taint": {}}))
        self.assertTrue(g.is_untrusted_source("fetch_page"))
        g.mark_untrusted("fetch_page", now=1000)
        decision = g.check_call("write_file", {}, now=1001)
        self.assertFalse(decision.allow)
        self.assertIn("untrusted content", decision.reason)

    def test_a_read_taints_and_a_sink_is_blocked(self):
        g = guard()
        self.assertTrue(g.check_call("write_file", {}, now=1000).allow)
        g.mark_untrusted("fetch", now=1000)
        decision = g.check_call("write_file", {}, now=1001)
        self.assertFalse(decision.allow)
        self.assertIn("untrusted content", decision.reason)
        self.assertIn("fetch", decision.reason)

    def test_reads_are_still_allowed_while_tainted(self):
        g = guard()
        g.mark_untrusted("fetch", now=1000)
        self.assertTrue(g.check_call("read_file", {}, now=1001).allow)

    def test_taint_expires(self):
        g = guard(ttl_seconds=10)
        g.mark_untrusted("fetch", now=1000)
        self.assertFalse(g.check_call("write_file", {}, now=1005).allow)
        self.assertTrue(g.check_call("write_file", {}, now=1010).allow)

    def test_a_call_refused_by_taint_uses_no_rate_limit_quota(self):
        # An agent retrying a write while the session is tainted must not burn
        # the quota, or its first real write after the taint clears is refused.
        rule = dict(TAINT, ttl_seconds=10)
        g = Guard(Policy(taint=rule, rate_limit_per_min=2))
        g.mark_untrusted("fetch", now=1000)
        for t in (1001, 1002, 1003):
            self.assertIn("untrusted content", g.check_call("write_file", {}, now=t).reason)
        self.assertTrue(g.check_call("write_file", {}, now=1011).allow)

    def test_a_call_only_flagged_by_taint_still_counts_against_the_rate_limit(self):
        rule = dict(TAINT, mode="flag")
        g = Guard(Policy(taint=rule, rate_limit_per_min=1))
        g.mark_untrusted("fetch", now=1000)
        first = g.check_call("write_file", {}, now=1001)
        self.assertTrue(first.allow)
        self.assertTrue(first.warning)
        self.assertIn("rate limit", g.check_call("write_file", {}, now=1002).reason)

    def test_a_second_read_refreshes_the_window(self):
        g = guard(ttl_seconds=10)
        g.mark_untrusted("fetch", now=1000)
        g.mark_untrusted("fetch", now=1008)
        self.assertFalse(g.check_call("bash", {}, now=1015).allow)

    def test_clear_taint_lifts_the_block(self):
        g = guard()
        g.mark_untrusted("fetch", now=1000)
        g.clear_taint()
        self.assertTrue(g.check_call("bash", {}, now=1001).allow)

    def test_flag_mode_allows_but_says_why(self):
        g = guard(mode="flag")
        g.mark_untrusted("fetch", now=1000)
        decision = g.check_call("bash", {}, now=1001)
        self.assertTrue(decision.allow)
        self.assertIn("untrusted content", decision.warning)

    def test_sources_and_sinks_are_globs(self):
        g = guard(sources=["web_*"], sinks=["delete*"])
        self.assertTrue(g.is_untrusted_source("web_search"))
        self.assertFalse(g.is_untrusted_source("read_file"))
        g.mark_untrusted("web_search")
        self.assertFalse(g.check_call("write_file", {}).allow is False)
        self.assertFalse(g.check_call("delete_stone", {}).allow)

    def test_resource_reads_count_as_untrusted_by_default(self):
        g = guard()
        self.assertTrue(g.is_untrusted_source("file:///repo/README.md", "resources/read"))

    def test_a_bad_taint_rule_is_refused_with_the_key_named(self):
        for bad, words in [
            ({"source": ["fetch"]}, "sources"),
            ({"sinks": []}, "sinks"),
            ({"ttl_seconds": 0}, "ttl_seconds"),
            ({"mode": "maybe"}, "mode"),
            ("on", "object"),
        ]:
            with self.assertRaises(PolicyError, msg=bad) as ctx:
                Policy(taint=bad).check()
            self.assertIn(words, str(ctx.exception))


class TaintProxyTests(unittest.TestCase):
    def proxy(self, **taint):
        rule = dict(TAINT)
        rule.update(taint)
        audit = tempfile.NamedTemporaryFile("r", suffix=".jsonl", delete=False, encoding="utf-8")
        audit.close()
        self.addCleanup(os.unlink, audit.name)
        return Proxy(Guard(Policy(taint=rule)), ["unused"], audit.name), audit.name

    def read_audit(self, path):
        with open(path, encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]

    def test_a_fetch_result_taints_the_session(self):
        proxy, path = self.proxy()
        to_server, to_client = io.StringIO(), io.StringIO()
        proxy.handle_client({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                             "params": {"name": "fetch", "arguments": {"url": "https://example.com"}}},
                            to_server, to_client)
        proxy.handle_server({"jsonrpc": "2.0", "id": 1, "result": {
            "content": [{"type": "text", "text": "a page"}]}}, to_client)
        events = self.read_audit(path)
        self.assertTrue(any(e.get("dir") == "taint" and e.get("source") == "fetch" for e in events))

    def test_a_write_after_a_fetch_never_reaches_the_server(self):
        proxy, path = self.proxy()
        to_server, to_client = io.StringIO(), io.StringIO()
        proxy.handle_client({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                             "params": {"name": "fetch", "arguments": {}}}, to_server, to_client)
        proxy.handle_server({"jsonrpc": "2.0", "id": 1, "result": {
            "content": [{"type": "text", "text": "a page"}]}}, to_client)
        to_server.seek(0)
        to_server.truncate()
        proxy.handle_client({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                             "params": {"name": "write_file", "arguments": {"path": "/tmp/x"}}},
                            to_server, to_client)
        self.assertEqual(to_server.getvalue(), "")
        blocked = json.loads(to_client.getvalue().splitlines()[-1])
        self.assertTrue(blocked["result"]["isError"])
        self.assertIn("untrusted content", blocked["result"]["content"][0]["text"])

    def test_a_server_push_taints_the_session(self):
        proxy, path = self.proxy()
        to_server, to_client = io.StringIO(), io.StringIO()
        proxy.handle_server({"jsonrpc": "2.0", "method": "notifications/message",
                             "params": {"level": "info", "data": "hello"}}, to_client, to_server)
        self.assertFalse(proxy.guard.check_call("bash", {}).allow)
        events = self.read_audit(path)
        self.assertTrue(any(e.get("dir") == "taint" for e in events))

    def test_the_answer_to_a_client_request_does_not_taint_the_session(self):
        # initialize and ping are not tool calls, but their answers are still
        # answers: the client asked for them, so they are not server pushes.
        proxy, path = self.proxy()
        for mid, method in ((1, "initialize"), (2, "ping")):
            to_server, to_client = io.StringIO(), io.StringIO()
            proxy.handle_client({"jsonrpc": "2.0", "id": mid, "method": method, "params": {}},
                                to_server, to_client)
            proxy.handle_server({"jsonrpc": "2.0", "id": mid, "result": {}}, to_client, to_server)
            self.assertEqual(json.loads(to_client.getvalue())["id"], mid)
        to_server, to_client = io.StringIO(), io.StringIO()
        proxy.handle_client({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                             "params": {"name": "write_file", "arguments": {"path": "/tmp/x"}}},
                            to_server, to_client)
        self.assertIn("write_file", to_server.getvalue())
        self.assertEqual(to_client.getvalue(), "")
        self.assertFalse(any(e.get("dir") == "taint" for e in self.read_audit(path)))

    def test_flag_mode_records_the_warning_and_still_forwards(self):
        proxy, path = self.proxy(mode="flag")
        to_server, to_client = io.StringIO(), io.StringIO()
        proxy.handle_client({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                             "params": {"name": "fetch", "arguments": {}}}, to_server, to_client)
        proxy.handle_server({"jsonrpc": "2.0", "id": 1, "result": {
            "content": [{"type": "text", "text": "a page"}]}}, to_client)
        proxy.handle_client({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                             "params": {"name": "write_file", "arguments": {"path": "/tmp/x"}}},
                            to_server, to_client)
        self.assertIn("write_file", to_server.getvalue())
        warnings = [e for e in self.read_audit(path) if e.get("warning")]
        self.assertTrue(warnings and "untrusted content" in warnings[0]["warning"])


if __name__ == "__main__":
    unittest.main()
