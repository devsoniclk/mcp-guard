import unittest

from mcp_guard import Guard, Policy
from mcp_guard.schema import SchemaError

READ_FILE = {
    "type": "object",
    "required": ["path"],
    "properties": {
        "path": {"type": "string", "pattern": r"^/workspace/", "maxLength": 200},
        "encoding": {"enum": ["utf-8", "latin-1"]},
    },
    "additionalProperties": False,
}


class ArgSchemaTests(unittest.TestCase):
    def guard(self, **schemas):
        return Guard(Policy(arg_schemas=schemas))

    def test_valid_call_passes(self):
        g = self.guard(read_file=READ_FILE)
        self.assertTrue(g.check_call("read_file", {"path": "/workspace/a.txt"}).allow)
        self.assertTrue(
            g.check_call("read_file", {"path": "/workspace/a", "encoding": "utf-8"}).allow
        )

    def test_rejections_name_the_problem(self):
        g = self.guard(read_file=READ_FILE)
        cases = {
            "required": {},
            "pattern": {"path": "/etc/hosts"},
            "type": {"path": 5},
            "one of": {"path": "/workspace/a", "encoding": "utf-16"},
            "not allowed": {"path": "/workspace/a", "mode": "w"},
            "longer than": {"path": "/workspace/" + "a" * 200},
        }
        for words, args in cases.items():
            d = g.check_call("read_file", args)
            self.assertFalse(d.allow, args)
            self.assertIn("schema", d.reason)
            self.assertIn(words, d.reason)

    def test_missing_arguments_are_checked_as_empty_object(self):
        g = self.guard(read_file=READ_FILE)
        self.assertFalse(g.check_call("read_file", None).allow)

    def test_tools_without_a_schema_are_unaffected(self):
        g = self.guard(read_file=READ_FILE)
        self.assertTrue(g.check_call("list_directory", {"anything": 1}).allow)

    def test_exact_name_beats_glob(self):
        g = self.guard(
            **{"search_*": {"properties": {"q": {"maxLength": 3}}}, "search_code": True}
        )
        self.assertFalse(g.check_call("search_web", {"q": "long query"}).allow)
        self.assertTrue(g.check_call("search_code", {"q": "long query"}).allow)

    def test_json_types(self):
        g = self.guard(
            t={
                "type": "object",
                "properties": {
                    "n": {"type": "integer", "minimum": 1, "maximum": 10},
                    "flag": {"type": "boolean"},
                    "tags": {"type": "array", "items": {"type": "string"}, "maxItems": 2},
                },
            }
        )
        self.assertTrue(g.check_call("t", {"n": 3, "flag": True, "tags": ["a"]}).allow)
        self.assertTrue(g.check_call("t", {"n": 3.0}).allow)
        self.assertFalse(g.check_call("t", {"n": True}).allow)
        self.assertFalse(g.check_call("t", {"n": 2.5}).allow)
        self.assertFalse(g.check_call("t", {"n": 11}).allow)
        self.assertFalse(g.check_call("t", {"flag": 1}).allow)
        self.assertFalse(g.check_call("t", {"tags": ["a", 2]}).allow)
        self.assertFalse(g.check_call("t", {"tags": ["a", "b", "c"]}).allow)

    def test_nan_and_infinity_do_not_slip_past_number_bounds(self):
        # Python's json reads NaN and Infinity from a client, though JSON has
        # no such numbers. NaN compares false with every bound, so a schema
        # capped at 10 let it through to the server.
        import json
        g = self.guard(t={"properties": {
            "amount": {"type": "number", "minimum": 0, "maximum": 10},
            "limit": {"maximum": 10},
            "any": {"type": "number"},
        }})
        for name in ("amount", "limit", "any"):
            for literal in ("NaN", "Infinity", "-Infinity"):
                args = json.loads('{"%s": %s}' % (name, literal))
                self.assertFalse(g.check_call("t", args).allow, (name, literal))
        self.assertTrue(g.check_call("t", {"amount": 9.5, "limit": -1e300, "any": 0}).allow)

    def test_enum_does_not_confuse_true_with_one(self):
        g = self.guard(t={"properties": {"x": {"enum": [1]}}})
        self.assertTrue(g.check_call("t", {"x": 1}).allow)
        self.assertFalse(g.check_call("t", {"x": True}).allow)

    def test_unsupported_or_broken_schemas_fail_at_load(self):
        for bad in (
            {"type": "object", "oneOf": []},
            {"type": "strng"},
            {"pattern": "("},
            {"properties": {"a": {"format": "email"}}},
            {"maxLength": -1},
            "not a schema",
        ):
            with self.assertRaises(SchemaError, msg=bad):
                self.guard(t=bad)

    def test_deny_args_still_apply(self):
        g = self.guard(shell={"type": "object"})
        self.assertFalse(g.check_call("shell", {"cmd": "rm -rf /"}).allow)


if __name__ == "__main__":
    unittest.main()
