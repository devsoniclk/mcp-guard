# Reporting a vulnerability

Open a private report through GitHub's security advisories on this repository:
Security tab, then "Report a vulnerability". That keeps the details private
until there is a fix.

Please do not open a public issue for a bypass.

## What counts

mcp-guard's job is to make a decision about every message. A report is in scope
if it shows one of these going wrong:

- A tool call that the policy should refuse, reaching the server.
- A secret that the redaction rules should catch, reaching the model.
- A result or listing whose injected text reaches the model when `injection` is
  set to `block`.
- An audit record that says something other than what happened, or a decision
  that leaves no record at all.
- A message that is altered in transit between client and server: the proxy is
  supposed to be transparent to everything it allows.

## What is not a vulnerability

The limits are documented in the README and are real: pattern matching can be
paraphrased past, and no proxy can decide intent. A crafted prompt that gets
past the detectors without a bug in the engine is a detection gap, and still
worth reporting, but say so plainly rather than calling it a bypass.

## What to include

The policy file, the messages sent in each direction, the version, and what you
expected instead. A failing test against `Guard` or `Proxy` is the fastest
possible report.

## What happens next

There is no formal response time. Reports get an answer, a fix when one is
possible, and credit in the release notes unless you would rather not be named.
