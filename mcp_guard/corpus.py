"""Run the attack corpus: one message per case, one expected decision each.

    python -m mcp_guard.corpus            # print a table and a summary
    python -m mcp_guard.corpus --quiet    # summary only, exit 1 on any miss

The corpus is data (mcp_guard/corpus.json), not code, so a case can be added
without touching the guard. Tests run the same file. It ships inside the
package, so the command works from an installed wheel, not only a checkout.
"""
import argparse
import json
import os
import sys

from .policy import Guard, Policy

DEFAULT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "corpus.json")


def load(path=None):
    with open(path or DEFAULT_PATH, encoding="utf-8") as fh:
        return json.load(fh)


def run(cases):
    """Yield (case_id, kind, ok, detail) for every case."""
    calls = Guard(Policy())
    results = Guard(Policy(injection="flag"))
    listings = Guard(Policy(injection="flag"))

    for case in cases.get("calls", []):
        d = calls.check_call(case["tool"], case["args"])
        ok = d.allow == case["allow"]
        yield case["id"], "call", ok, "allowed" if d.allow else "blocked: %s" % d.reason

    for case in cases.get("results", []):
        if "json" in case:
            # A structured result, where a secret can sit in a key as easily as
            # in a value.
            payload = {"structuredContent": case["json"]}
        else:
            payload = {"content": [{"type": "text", "text": case["text"]}]}
        _, report = results.filter_result(payload)
        flagged = bool(report["injection"])
        redacted = report["redacted"]
        ok = flagged == case["injection"]
        if "redacted" in case:
            ok = ok and all(kind in redacted for kind in case["redacted"])
        yield case["id"], "result", ok, "injection=%s redacted=%s" % (flagged, redacted or "-")

    for case in cases.get("listings", []):
        out, report = listings.filter_result(
            {"tools": [{"name": case["tool"], "description": case["description"]}]},
            method="tools/list")
        text = json.dumps(out)
        flagged = bool(report["injection"]) or "[mcp-guard]" in text
        ok = flagged == case["injection"]
        yield case["id"], "listing", ok, "injection=%s" % flagged


def main(argv=None):
    p = argparse.ArgumentParser(prog="mcp-guard corpus",
                                description="Run the attack corpus against the guard.")
    p.add_argument("--path", help="cases file (default: the corpus shipped with mcp-guard)")
    p.add_argument("--quiet", action="store_true", help="print only the summary")
    a = p.parse_args(argv)
    cases = load(a.path)
    total = passed = 0
    width = 0
    rows = []
    for cid, kind, ok, detail in run(cases):
        total += 1
        passed += 1 if ok else 0
        rows.append((cid, kind, ok, detail))
        width = max(width, len(cid))
    if not a.quiet:
        for cid, kind, ok, detail in rows:
            print("%-*s  %-7s  %-4s  %s" % (width, cid, kind, "ok" if ok else "MISS", detail))
    print("%d/%d cases as expected" % (passed, total))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
