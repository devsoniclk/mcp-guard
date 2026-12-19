# Design note: input requests, and what a proxy should model

Status: **decided 2026-12-19**, implemented in b1db048.

Decisions taken by the owner, on the recommendations in this note:

1. **MRTR: option B, structural read-only**, with D (refuse `input_required`)
   available as the `input_requests.mode: "deny"` setting. A proxy that cannot
   say "not allowed here" is not doing the job it exists for.
2. **Header derivation: option 2, pass through**, with option 1 (refuse a tool
   never seen listed) behind `--strict-headers`. Letting the server enforce its
   own contract is easier to audit than a proxy that quietly fetches schemas.
3. **An elicitation answer is untrusted content**: treated exactly like a
   fetched page for taint tracking.

## What the specification now does

In 2026-07-28 a server never sends a JSON-RPC request. When a call needs
something from the client — an answer from the user, a sample from the model, a
list of roots — the server answers the call with a result whose `resultType` is
`input_required`, carrying the questions inside the result as *input requests*
(Multi Round-Trip Requests). The client answers them and calls again, and the
server continues. Sampling and root directory lists are deprecated as client
features; elicitation is the live one.

## What mcp-guard does today

- `Proxy._scan_unprompted` treats a server-initiated request as a normal case and
  answers a withheld one with an error. That is the 2025-11-25-and-earlier
  shape, and against a 2026-07-28 server it never fires.
- An `input_required` result is scanned as anonymous text (so injection inside
  it is still caught), recorded in the audit log, and marks the session tainted.
  Nothing about it is understood structurally: the proxy cannot say whether it
  carried an elicitation or a sampling request, cannot apply a different policy
  to either, and cannot refuse one while allowing the call.

## The decision

How much of the input-request flow should a proxy model?

**A. Transparent.** Keep passing `input_required` through, scan its text, record
that a call paused. Nothing structural.
*Costs:* the cheapest and least likely to break a working client. No policy on
what a server asks the user, no way to refuse an elicitation without refusing
the whole call, and the audit log cannot say what was asked.

**B. Structural, read-only.** Parse `inputRequests`, label each by type
(`elicitation`, `sampling`, `roots`), audit the type and scan each request on its
own, and let the policy allow or deny per type. To deny, the proxy answers the
call with an error instead of delivering the `input_required` result. It does not
synthesize or alter the client's answers.
*Costs:* a real policy surface over the one server-to-client interaction that is
still live, and the proxy stays stateless: it reads a result, it does not hold a
conversation. The deny path is coarse, because refusing one input request means
refusing the call that asked.

**C. Full participant.** Track the round trip — original call, input request,
client's answer, follow-up call — correlate them, and police the answers as they
go back.
*Costs:* the proxy then holds state the specification puts in the client, has to
recover when a client answers out of band, and has to decide what a "cancelled"
round trip means. Most faithful, most to get wrong, and the most likely to
misread a server that legitimately asks two things in sequence.

**D. Refuse `input_required` outright.** Treat a paused call as a failed call.
*Costs:* simple and very safe, but it breaks any server that asks a question,
which is most of the interesting ones. Only defensible as a strict mode.

**Recommendation: B, with D available as the strict setting.** B is where a
security proxy earns its keep: it can say "this server asked the user for
credentials mid-call, and that is not allowed here" without pretending to be the
client. C is a client feature, and building it into a proxy duplicates state
that will drift from the real client's.

## The header-derivation question (from #9)

The Streamable HTTP headers include `Mcp-Param-*` for tool parameters a server
annotated with `x-mcp-header`. A client knows those annotations from
`tools/list`. mcp-guard only learns them by watching a `tools/list` result pass
through, so a call for a tool it has never seen listed cannot be given its
headers. Three ways out, and none of them is free:

1. **Refuse the call.** Safe and honest, but it breaks a client that calls a tool
   without listing first, and it breaks every session that restarted the proxy
   after listing.
2. **Pass it through without the headers** and let the server answer
   `HeaderMismatch`. Transparent, and the failure is the server's own, but the
   user sees a server error for something mcp-guard could have known, and a
   server that does not validate headers will accept the call with the
   annotations unenforced.
3. **Fetch `tools/list` itself** on first use of an unknown tool. Removes the
   gap, at the cost of a request the client did not make, which has to be
   recorded in the audit log and can itself fail.

**Recommendation: 2 by default, 1 under a strict policy flag**, because a proxy
that silently invents requests is harder to reason about than one that lets the
server enforce its own contract. That is a recommendation, not a decision.

## What is needed to close #11

- A choice among A, B, C, D (recommendation: B, with D as a strict mode).
- A choice among 1, 2, 3 for header derivation (recommendation: 2, with 1 under
  a strict flag).
- Whether the taint rule should treat an elicitation answer as untrusted content
  in the same way a fetched page is.
