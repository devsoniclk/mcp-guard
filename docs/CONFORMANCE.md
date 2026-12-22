# Conformance with the MCP specification

Checked against the current revision, **2026-07-28**
(`modelcontextprotocol.io/specification/latest`, versioning page: "The current
protocol version is 2026-07-28").

mcp-guard was written against the handshake-era revisions (2025-06-18 and
earlier): an `initialize` exchange, `Mcp-Session-Id` sessions, and servers that
could send requests of their own. The 2026-07-28 revision keeps JSON-RPC and the
two standard transports but changes the lifecycle, the shape of results, the
Streamable HTTP binding, and who is allowed to initiate a request. This page is
what mcp-guard does today, and where it does not match.

Nothing here is fixed yet. Each gap below is filed as its own issue, worst
first:

| Gap | Issue |
|---|---|
| 1. No request metadata or `MCP-Protocol-Version` | #9 (fixed in 135ace3) |
| 2. `subscriptions/listen` stalls the proxy | #10 (fixed in fc301aa) |
| 3. Server-initiated requests instead of MRTR input requests | #11 (fixed in b1db048; design note in docs/design/) |
| 4. Error codes in the legacy sub-range | #12 (fixed in 36c70cf) |
| 5. Cancellation over Streamable HTTP | #13 (fixed in db15858) |
| 6. `resultType` ignored | #14 (fixed in b34de8b) |
| 7. Non-MCP bytes on stdio dropped silently | #15 (fixed) |

## What mcp-guard does, and conforms on

- **stdio framing** (Transports / stdio, "Messages"): one newline-delimited
  JSON-RPC message per line in each direction, nothing else written to the
  server's stdin.
- **Message shape** (Basic / Overview, "Messages"): a message that is not a
  JSON-RPC request object is refused with `-32600` rather than forwarded, and a
  `null` or non-string/number `id` is refused, which matches "the ID MUST NOT be
  `null`".
- **Transparency**: every message mcp-guard allows is forwarded byte for byte, so
  `_meta`, `resultType` and extension fields reach the other side unchanged on
  both transports.
- **Server features**: `tools/call`, `tools/list`, `resources/read`,
  `resources/list`, `resources/templates/list`, `prompts/get` and
  `prompts/list` results are scanned for secrets and injection, and tool calls
  are checked against the policy.

## Gaps, worst first

### 1. The HTTP transport sends no request metadata, and no `MCP-Protocol-Version`

Spec: *Versioning, "Negotiation"* and *Transports / Streamable HTTP, "Sending
Messages"* item 3 — the client MUST include the request metadata headers on each
POST, and on Streamable HTTP the protocol version is also carried in the
`MCP-Protocol-Version` header. `server/discover` is a mandatory RPC that returns
the versions and capabilities a server supports.

Today: `mcp_guard/transport.py` sends `content-type` and `accept` only. A
conforming 2026-07-28 server is entitled to answer `-32020 HeaderMismatch`, and
mcp-guard has no way to discover which versions a server supports. This is the
one gap that makes the new transport unable to talk to a conforming server at
all.

### 2. A `subscriptions/listen` stream stalls the proxy

Spec: *Transports / Streamable HTTP, "Receiving Messages"* — long-lived
notification streams are obtained with `subscriptions/listen`, whose response is
an SSE stream that stays open, and notifications on it are correlated by
`io.modelcontextprotocol/subscriptionId` in `_meta`.

Today: `HttpTransport.send` reads the response to the end before returning, and
the client loop is synchronous, so a `subscriptions/listen` request blocks every
later message on the connection. Notifications that arrive on such a stream are
also not associated with the subscription they belong to.

### 3. Server-initiated requests are handled as though the protocol still allowed them

Spec: *Basic / Overview, "Messages"* and *Transports / Streamable HTTP,
"Receiving Messages"* — servers MUST NOT initiate JSON-RPC requests; server-to-
client interactions (elicitation, sampling, roots) are carried as input requests
inside an `InputRequiredResult` (Multi Round-Trip Requests). Sampling and root
directory lists are deprecated as client features.

Today: `Proxy._scan_unprompted` treats a server request as a normal case and
answers a withheld one with an error, which is the 2025-11-25-and-earlier
behaviour. The current carrier, `InputRequiredResult.inputRequests`, is scanned
only as anonymous text: mcp-guard cannot tell an elicitation from a sampling
request, cannot apply a different policy to either, and does not record which
kind it saw.

### 4. mcp-guard's own error codes are in the legacy sub-range

Spec: *Basic / Overview, "Error Codes"* — `-32000` to `-32019` is legacy, "new
implementations SHOULD NOT use codes from this sub-range at all"; `-32600` is
the JSON-RPC Invalid Request code, not a policy code; `-32020`, `-32021` and
`-32022` are defined for header mismatch, missing capability and unsupported
version.

Today: the proxy answers a withheld result with `-32001`, a dead server or
transport failure with `-32000`, and a policy withholding with `-32600`. A client
cannot tell a policy refusal from a malformed request, and none of the three
codes means what the specification says it means.

### 5. Cancellation over Streamable HTTP cannot be honoured

Spec: *Transports / Streamable HTTP, "Receiving Messages"* and *"Cancellation"* —
on Streamable HTTP the client cancels by closing the request's response stream;
`notifications/cancelled` is a stdio-only signal.

Today: the HTTP client is synchronous, so a `notifications/cancelled` from the
client is forwarded nowhere and has no effect, the POST runs to completion, and
the result is still delivered to a client that has stopped waiting for it. A
cancelled tool call can still publish, write or spend.

### 6. `resultType` is ignored

Spec: *Basic / Overview, "Result Responses"* and *"ResultType"* — every result
MUST carry a `resultType` of `complete`, `input_required`, or a value defined by
an extension the peers advertised; an absent `resultType` MUST be treated as
`complete`.

Today: the passthrough is right for `complete` and for the backwards-compatible
absent case, but mcp-guard never reads the field, so an `input_required` result
is scanned like any other, the audit log cannot say that a call paused for input,
and a result whose `resultType` the client would reject is passed on anyway.

### 7. Non-MCP bytes on stdio are dropped silently

Spec: *Transports / stdio, "Receiving Messages"* — the server MUST NOT write
anything to stdout that is not a valid MCP message, and a notification stream is
correlated by `_meta`.

Today: `Proxy.run` skips a line that does not parse as JSON and records nothing.
A server that writes a banner or a stray log line to stdout is a server that is
not conforming, and the operator never finds out; the same silence hides a
truncated or interleaved message.

## Not checked here

Authorization (OAuth for HTTP transports) is out of scope for mcp-guard: it
forwards whatever headers it is given and does not implement the authorization
framework. That is a deliberate boundary, not a gap, but it does mean mcp-guard
cannot be the thing that obtains or refreshes a server's token.
