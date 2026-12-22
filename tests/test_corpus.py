"""The corpus is a promise: these messages get these decisions. Keep it true."""
import os
import unittest

import mcp_guard
from mcp_guard.corpus import DEFAULT_PATH, load, run


class CorpusTests(unittest.TestCase):
    def test_every_case_gets_the_decision_it_expects(self):
        misses = [(cid, kind, detail) for cid, kind, ok, detail in run(load()) if not ok]
        self.assertEqual(misses, [], "corpus misses: %r" % (misses,))

    def test_the_corpus_ships_inside_the_package(self):
        # Only files under the package directory go into the wheel, so a
        # corpus kept beside it made `python -m mcp_guard.corpus` fail with
        # FileNotFoundError everywhere but a checkout.
        package_dir = os.path.dirname(os.path.abspath(mcp_guard.__file__))
        self.assertEqual(os.path.dirname(DEFAULT_PATH), package_dir)
        self.assertTrue(os.path.isfile(DEFAULT_PATH))
