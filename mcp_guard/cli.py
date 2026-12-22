import argparse
import os
import re
import sys

from .audit import DEFAULT_KEEP, DEFAULT_MAX_BYTES, format_summary, summarize
from .classifier import DEFAULT_TIMEOUT_MS
from .policy import (DEFAULT_TAINT_SINKS, DEFAULT_TAINT_SOURCES, DEFAULT_TAINT_TTL, Guard,
                     Policy, PolicyError)
from .schema import SchemaError
from .proxy import Proxy, ServerStartError
from .transport import CURRENT_PROTOCOL_VERSION, HttpTransport


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="mcp-guard",
        description="Run an MCP server behind a security policy. Usage: mcp-guard [opts] -- <server cmd...>, "
                    "mcp-guard --transport http --url <endpoint>, or mcp-guard demo to see it block an attack.")
    p.add_argument("--policy", help="policy JSON file")
    p.add_argument("--audit", help="append decisions to this JSONL file")
    p.add_argument("--audit-max-bytes", type=int, default=DEFAULT_MAX_BYTES,
                   help=f"rotate the audit file at this size (default {DEFAULT_MAX_BYTES}; 0 never rotates)")
    p.add_argument("--audit-keep", type=int, default=DEFAULT_KEEP,
                   help=f"rotated audit files to keep (default {DEFAULT_KEEP})")
    p.add_argument("--audit-summary", metavar="PATH",
                   help="print a summary of an audit log, including rotated files, and exit")
    p.add_argument("--transport", choices=("stdio", "http"), default="stdio",
                   help="how to reach the server: a local command over stdio (default) or a "
                        "remote Streamable HTTP endpoint")
    p.add_argument("--url", help="Streamable HTTP endpoint of the remote MCP server")
    p.add_argument("--header", action="append", default=[], metavar="NAME: VALUE",
                   help="extra request header for the HTTP transport, repeatable; "
                        "${NAME} in the value is read from the environment")
    p.add_argument("--http-timeout", type=float, default=30.0,
                   help="HTTP request timeout in seconds (default 30)")
    p.add_argument("--strict-headers", action="store_true",
                   help="over HTTP, refuse a tools/call for a tool whose schema was never "
                        "listed, instead of sending it without its Mcp-Param-* headers")
    p.add_argument("--protocol-version", default=CURRENT_PROTOCOL_VERSION,
                   help="MCP protocol version to send when a client message carries none "
                        f"(default {CURRENT_PROTOCOL_VERSION})")
    p.add_argument("--check-policy", action="store_true",
                   help="check --policy and exit without starting a server")
    p.add_argument("cmd", nargs=argparse.REMAINDER)
    a = p.parse_args(argv)
    cmd = a.cmd[1:] if a.cmd and a.cmd[0] == "--" else a.cmd
    if cmd and cmd[0] == "demo":
        if len(cmd) > 1:
            p.error("demo takes no arguments")
        from .demo import main as demo_main
        return demo_main()
    if a.audit_summary:
        if not os.path.exists(a.audit_summary):
            print(f"mcp-guard: no audit log at {a.audit_summary}", file=sys.stderr)
            return 2
        print(format_summary(summarize(a.audit_summary)))
        return 0
    if a.check_policy:
        if not a.policy:
            p.error("--check-policy needs --policy")
        if cmd:
            p.error("--check-policy does not take a server command")
        return _check(a.policy)
    if a.transport == "http":
        if not a.url:
            p.error("--transport http needs --url")
        if cmd:
            p.error("--transport http talks to --url; drop the server command")
        try:
            headers = dict(_header(h) for h in a.header)
        except ValueError as exc:
            p.error(str(exc))
    else:
        if a.url:
            p.error("--url is for --transport http")
        if not cmd:
            p.error("missing MCP server command after --")
    try:
        guard = Guard(Policy.load(a.policy), confirm=os.environ.get("MCP_GUARD_CONFIRM") == "1")
    except (PolicyError, SchemaError) as exc:
        # A policy file that can't be enforced is the operator's mistake, not a
        # crash: name what is wrong and stop before any server traffic moves.
        print(f"mcp-guard: {exc}", file=sys.stderr)
        return 2
    if a.audit:
        # Find out now, not at the first decision: a log that cannot be
        # written used to stop the proxy mid session, reported as the server
        # failing to start.
        try:
            with open(a.audit, "a", encoding="utf-8"):
                pass
        except OSError as exc:
            print(f"mcp-guard: cannot write the audit log {a.audit}: {exc.strerror or exc}",
                  file=sys.stderr)
            return 2
    if a.transport == "http":
        return Proxy(guard, [], a.audit, a.audit_max_bytes, a.audit_keep).run_http(
            HttpTransport(a.url, headers=headers, timeout=a.http_timeout,
                          protocol_version=a.protocol_version, concurrent=True,
                          strict_headers=a.strict_headers))
    try:
        return Proxy(guard, cmd, a.audit, a.audit_max_bytes, a.audit_keep).run()
    except ServerStartError as exc:
        # A command that cannot start is a config mistake: name it and stop,
        # rather than a traceback in the middle of someone's first run.
        print(f"mcp-guard: {exc}", file=sys.stderr)
        print(f"  check that {cmd[0]!r} is on PATH, or pass its full path after --",
              file=sys.stderr)
        return 2


_ENV_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _header(raw: str):
    name, sep, value = raw.partition(":")
    if not sep or not name.strip():
        raise ValueError(f"--header needs 'Name: value', not {raw!r}")
    return name.strip(), _expand_env(value.strip(), name.strip())


def _expand_env(value: str, header: str) -> str:
    """Replace ${NAME} with the environment variable NAME.

    MCP clients start mcp-guard without a shell, so nothing else expands a
    variable written in a config file, and a token would otherwise have to sit
    in the args in plain text. A variable that is not set stops startup rather
    than sending an empty credential.
    """
    def lookup(match):
        var = match.group(1)
        if var not in os.environ:
            raise ValueError(f"--header {header} refers to ${{{var}}}, which is not set")
        return os.environ[var]
    return _ENV_REF.sub(lookup, value)


def _check(path: str) -> int:
    """Load and validate a policy file, reporting what it will enforce."""
    try:
        policy = Policy.load(path)
        guard = Guard(policy)
    except (PolicyError, SchemaError) as exc:
        print(f"mcp-guard: {exc}", file=sys.stderr)
        return 2
    print(f"{path}: ok")
    print(f"  tools allowed: {', '.join(policy.allow_tools) or 'none'}")
    print(f"  tools denied:  {', '.join(policy.deny_tools) or 'none'}")
    print(f"  confirm:       {', '.join(policy.require_confirm) or 'none'}")
    print(f"  argument rules: {len(policy.deny_args)}")
    print(f"  arg schemas:   {len(policy.arg_schemas)}")
    print(f"  redaction:     {'on' if policy.redact_secrets else 'off'}")
    print(f"  injection:     {policy.injection}")
    print(f"  rate limit:    {policy.rate_limit_per_min or 'off'}")
    print(f"  taint:         {_describe_taint(guard)}")
    print(f"  classifier:    {_describe_classifier(policy.classifier)}")
    print(f"  input requests: {_describe_input_requests(policy.input_requests)}")
    return 0


def _describe_taint(guard: Guard) -> str:
    # Asked of the guard, not the file, so the line says what will be enforced.
    rule = guard._taint_rule()
    if rule is None:
        return "off"
    sources = rule.get("sources", DEFAULT_TAINT_SOURCES)
    sinks = rule.get("sinks", DEFAULT_TAINT_SINKS)
    return (f"{rule.get('mode', 'block')}, {rule.get('ttl_seconds', DEFAULT_TAINT_TTL)}s, "
            f"{len(sources)} source(s), {len(sinks)} sink(s)")


def _describe_classifier(spec) -> str:
    if spec is None or spec.get("mode", "flag") == "off":
        return "off"
    # The program only: its arguments can carry a key, and this goes to CI logs.
    return (f"{spec['command'][0]} ({spec.get('mode', 'flag')}, "
            f"{spec.get('timeout_ms', DEFAULT_TIMEOUT_MS)} ms)")


def _describe_input_requests(rule) -> str:
    if rule is None:
        return "passed through"
    if rule.get("mode", "allow") == "deny":
        return "deny"
    types = rule.get("types") or []
    return "allow " + (", ".join(types) if types else "any type")


if __name__ == "__main__":
    sys.exit(main())
