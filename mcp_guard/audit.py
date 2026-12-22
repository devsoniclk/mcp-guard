"""The audit log: keeping it bounded, and reading it back.

Every decision mcp-guard makes can go to a JSONL file. Left alone that file
grows for as long as the server runs, so it rotates by size, and this module
also turns the file back into the numbers an operator actually wants: how many
calls were allowed, which tools were refused and why, what was redacted, and
whether anything looked like injection.
"""
import json
import os
from collections import Counter
from typing import Any, Dict, Iterator, List, Optional, Tuple

DEFAULT_MAX_BYTES = 5 * 1024 * 1024
DEFAULT_KEEP = 3


def rotate(path: str, max_bytes: int = DEFAULT_MAX_BYTES, keep: int = DEFAULT_KEEP) -> bool:
    """Move *path* to path.1 once it reaches *max_bytes*, keeping *keep* of them.

    Returns True when it rotated. Rotation happens on a size the caller has
    already accounted for, so the check here is cheap and the answer is exact.
    """
    if max_bytes <= 0 or not os.path.exists(path):
        return False
    try:
        if os.path.getsize(path) < max_bytes:
            return False
    except OSError:
        return False
    if keep <= 0:
        os.remove(path)
        return True
    oldest = "%s.%d" % (path, keep)
    if os.path.exists(oldest):
        os.remove(oldest)
    for index in range(keep - 1, 0, -1):
        source = "%s.%d" % (path, index)
        if os.path.exists(source):
            os.replace(source, "%s.%d" % (path, index + 1))
    os.replace(path, path + ".1")
    return True


def audit_files(path: str) -> List[str]:
    """The live file first, then the rotated ones, newest first."""
    files = [path] if os.path.exists(path) else []
    index = 1
    while os.path.exists("%s.%d" % (path, index)):
        files.append("%s.%d" % (path, index))
        index += 1
    return files


def _events(path: str, unreadable: List[int]) -> Iterator[Dict[str, Any]]:
    """Yield the events in the log and its rotated files.

    *unreadable* is a one-item list the caller owns, so the count survives the
    iteration: a generator cannot return a value.
    """
    for name in audit_files(path):
        try:
            with open(name, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        event = json.loads(line)
                    except json.JSONDecodeError:
                        unreadable[0] += 1
                        continue
                    if isinstance(event, dict):
                        yield event
                    else:
                        unreadable[0] += 1
        except OSError:
            unreadable[0] += 1


def summarize(path: str) -> Dict[str, Any]:
    """Count what the audit log recorded, across the rotated files too."""
    unreadable = [0]
    events = _events(path, unreadable)
    files = audit_files(path)
    counts: Counter = Counter()
    blocked_tools: Counter = Counter()
    blocked_reasons: Counter = Counter()
    redacted: Counter = Counter()
    first: Optional[float] = None
    last: Optional[float] = None
    total = 0

    for event in events:
        total += 1
        counts[event.get("dir") or "unknown"] += 1
        ts = event.get("ts")
        if isinstance(ts, (int, float)):
            first = ts if first is None else min(first, ts)
            last = ts if last is None else max(last, ts)
        if event.get("dir") == "call" and event.get("failed"):
            # A call the server never answered, because the transport failed
            # or the server had exited. The guard's own decision on it is
            # already counted, so this is not a second call.
            counts["call_failed"] += 1
        elif event.get("dir") == "call" and "cancelled" not in event:
            # A cancellation is recorded under "call" too, but it is the client
            # abandoning a request, not a call the guard decided on.
            if event.get("allowed"):
                counts["call_allowed"] += 1
            else:
                counts["call_blocked"] += 1
                if event.get("tool"):
                    blocked_tools[str(event["tool"])] += 1
                if event.get("reason"):
                    blocked_reasons[str(event["reason"])] += 1
            if event.get("warning"):
                counts["call_warned"] += 1
        # A server push is scanned as a result is, so what the scan found
        # there counts the same way.
        if event.get("dir") in ("result", "server"):
            for kind in event.get("redacted") or []:
                redacted[str(kind)] += 1
            if event.get("injection"):
                counts["injection_flagged"] += 1
        if event.get("dir") == "taint":
            counts["taint_sources"] += 1
        if event.get("withheld"):
            counts["withheld"] += 1

    return {
        "path": path,
        "files": files,
        "events": total,
        "unreadable": unreadable[0],
        "first_ts": first,
        "last_ts": last,
        "by_dir": dict(counts),
        "blocked_tools": blocked_tools.most_common(5),
        "blocked_reasons": blocked_reasons.most_common(5),
        "redacted": redacted.most_common(),
    }


def _stamp(ts: Optional[float]) -> str:
    if ts is None:
        return "?"
    import datetime
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


def _short_reason(reason: str, limit: int = 60) -> str:
    """A reason, cut at a word boundary and marked as cut.

    Rule patterns have no spaces, so the cut can land inside one; the ellipsis
    is there so a report line never looks like a complete sentence.
    """
    text = " ".join(str(reason).split())
    if len(text) <= limit:
        return text
    cut = text[:limit - 4]          # room for the marker, so the line keeps its width
    space = cut.rfind(" ")
    if space >= (limit - 4) // 2:
        cut = cut[:space]
    return cut.rstrip(" ,;:") + " ..."


def format_summary(summary: Dict[str, Any]) -> str:
    """A short report an operator can read without a JSON tool."""
    lines = ["mcp-guard audit: %s" % summary["path"]]
    if not summary["events"]:
        lines.append("  no events recorded")
        return "\n".join(lines)
    span = "%s .. %s" % (_stamp(summary["first_ts"]), _stamp(summary["last_ts"]))
    lines.append("  %d events in %d file(s), %s" % (
        summary["events"], len(summary["files"]), span))
    if summary["unreadable"]:
        lines.append("  %d unreadable line(s)" % summary["unreadable"])
    counts = summary["by_dir"]
    lines.append("  calls        %d allowed, %d blocked, %d warned" % (
        counts.get("call_allowed", 0), counts.get("call_blocked", 0), counts.get("call_warned", 0)))
    if counts.get("call_failed"):
        lines.append("  failed       %d request(s) the server never answered" % counts["call_failed"])
    if summary["blocked_tools"]:
        lines.append("  blocked      " + ", ".join("%s %d" % (t, n) for t, n in summary["blocked_tools"]))
    if summary["blocked_reasons"]:
        shown = summary["blocked_reasons"][:3]
        text = ", ".join("%d x %s" % (n, _short_reason(r)) for r, n in shown)
        rest = len(summary["blocked_reasons"]) - len(shown)
        if rest > 0:
            text += ", +%d more reason(s)" % rest
        lines.append("  reasons      " + text)
    if summary["redacted"]:
        lines.append("  redacted     " + ", ".join("%s %d" % (k, n) for k, n in summary["redacted"]))
    lines.append("  injection    %d flagged" % counts.get("injection_flagged", 0))
    if counts.get("taint_sources"):
        lines.append("  taint        %d source(s) marked untrusted" % counts["taint_sources"])
    if counts.get("withheld"):
        lines.append("  withheld     %d server message(s)" % counts["withheld"])
    return "\n".join(lines)
