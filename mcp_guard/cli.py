import argparse
import os
import sys

from .policy import Guard, Policy, PolicyError
from .proxy import Proxy


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="mcp-guard",
        description="Run an MCP server behind a security policy. Usage: mcp-guard [opts] -- <server cmd...>")
    p.add_argument("--policy", help="policy JSON file")
    p.add_argument("--audit", help="append decisions to this JSONL file")
    p.add_argument("cmd", nargs=argparse.REMAINDER)
    a = p.parse_args(argv)
    cmd = a.cmd[1:] if a.cmd and a.cmd[0] == "--" else a.cmd
    if not cmd:
        p.error("missing MCP server command after --")
    try:
        guard = Guard(Policy.load(a.policy), confirm=os.environ.get("MCP_GUARD_CONFIRM") == "1")
    except PolicyError as exc:
        # A policy file that can't be enforced is the operator's mistake, not a
        # crash: name what is wrong and stop before any server traffic moves.
        print(f"mcp-guard: {exc}", file=sys.stderr)
        return 2
    return Proxy(guard, cmd, a.audit).run()


if __name__ == "__main__":
    sys.exit(main())
