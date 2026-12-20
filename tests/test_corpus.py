"""The corpus is a promise: these messages get these decisions. Keep it true."""
import unittest

from mcp_guard.corpus import load, run


class CorpusTests(unittest.TestCase):
    def test_every_case_gets_the_decision_it_expects(self):
        misses = [(cid, kind, detail) for cid, kind, ok, detail in run(load()) if not ok]
        self.assertEqual(misses, [], "corpus misses: %r" % (misses,))
