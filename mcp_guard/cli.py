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
    p.add_argument("--check-policy", action="store_true",
                   help="check --policy and exit without starting a server")
    p.add_argument("cmd", nargs=argparse.REMAINDER)
    a = p.parse_args(argv)
    cmd = a.cmd[1:] if a.cmd and a.cmd[0] == "--" else a.cmd
    if a.check_policy:
        if not a.policy:
            p.error("--check-policy needs --policy")
        if cmd:
            p.error("--check-policy does not take a server command")
        return _check(a.policy)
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


def _check(path: str) -> int:
    """Load and validate a policy file, reporting what it will enforce."""
    try:
        policy = Policy.load(path)
        Guard(policy)
    except PolicyError as exc:
        print(f"mcp-guard: {exc}", file=sys.stderr)
        return 2
    print(f"{path}: ok")
    print(f"  tools allowed: {', '.join(policy.allow_tools) or 'none'}")
    print(f"  tools denied:  {', '.join(policy.deny_tools) or 'none'}")
    print(f"  argument rules: {len(policy.deny_args)}")
    print(f"  arg schemas:   {len(policy.arg_schemas)}")
    print(f"  injection:     {policy.injection}")
    print(f"  rate limit:    {policy.rate_limit_per_min or 'off'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
