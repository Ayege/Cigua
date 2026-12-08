# ADR-0044: Session identity the agent cannot choose

- Status: Accepted (maintainer, 2026-12-07)
- Date: 2026-12-04

## Context

Flow control ([ADR-0016](0016-agent-information-flow-control.md)) keeps
provenance per (agent identity, session id). Approvals and standing denials
are bound to the session ([ADR-0039](0039-session-bound-approvals.md)), and a
policy grant's `maxCalls` is counted per (grant, agent, session).

The session id is whatever the caller sends: `x-cigua-session` on the proxy
and ext_proc paths, and `session` on the Scan API. A hijacked agent that has
read untrusted content in session A can send the next privileged call as
session B. B is clean, carries no standing denial, and gives a fresh grant
budget. ADR-0016's first amendment says another session does not inherit the
taint. It does not say that the agent picks the session.

The field doc of `maxCalls` ("bounds matching calls") and the help of
`cigua agent grant --max-calls` ("maximum calls") read as totals. Session
record: B158.

## Decision

1. **The session id comes from something the agent does not control.** The
   sources, in order of preference:
   - a session claim signed by the framework hook (SDK), verified with a key
     from the AgentPolicy;
   - the gateway (a JWT `sid` claim, or the downstream connection);
   - the Scan API key's task binding.

   A client header is used only when the AgentPolicy sets
   `sessionSource: client`, and the decision then records it.
2. **Unknown sessions are held after untrusted content.** If an agent has
   live untrusted content in any session, a privileged or egress call in a
   session the guard has never seen gets `unknown_session`. It is held (flow
   approve) or blocked (flow strict).
3. **Policy grant budgets count per (grant, agent).** A grant with an
   explicit `session` stays per session. The field doc and the CLI help say
   which applies.

## Consequences

- Agents that legitimately run many short sessions in parallel need a hook
  that signs session claims, or `sessionSource: client` with the residual
  risk shown in coverage.
- The `unknown_session` hold adds approvals when an agent opens a new task
  right after reading untrusted content. That is the intended cost.
- Grant budgets get stricter for policies that relied on per-session
  counting. This is a behaviour change, so it needs a CHANGELOG entry.

## Alternatives considered

- **One flow state per agent, no sessions.** This was the behaviour before
  sessions, and the AgentDojo work moved away from it: unrelated tasks of
  one agent taint each other.
- **Inherit taint across all sessions of an agent for 30 minutes.** It is
  simple, but it is the same as no sessions for busy agents.

## Implementation (2026-12-07)

**Where the session id comes from.** `app.SessionIdentity.Resolve`
(`core/app/sessionid.go`) is the one place that decides. Each inbound path
gathers the ids a request offers into `app.SessionSources` and asks
`guard.Engine.Session`. On ext_proc that happens in
`Server.sessionSources` (`adapters/inbound/extproc/session.go`). Resolve
takes the first source that applies:

1. **Claim**: the `X-Cigua-Session-Claim` header. It is verified only when
   the agent's AgentPolicy lists keys in the new `spec.sessionKeys` (at most
   8 names, each matching `^[A-Za-z0-9][-._A-Za-z0-9]*$`, up to 253
   characters). With keys listed, a claim that does not verify is refused
   with a 403, not read as "no claim". A claim under a policy without keys
   is ignored. Under a policy with keys, a request with no claim (and no
   gateway or key session) has no session and the origin `unsigned`.
2. **Gateway**: the header named by `cigua-guard -session-header` (Helm
   `guard.sessionHeader`), for example a JWT `sid` the gateway verified and
   copied with `claimToHeaders`. Only the ext_proc path reads it, and only
   when the flag is set. See [runtime guard](../runtime-guard.md#session-identity).
3. **Key**: the Scan API key's task binding, written
   `name=token@spiffe://...#task`. `CheckPrincipals` refuses, at start, a
   task that is not a valid session id.
4. **Client**: `X-Cigua-Session`, or the `session` field or attribute. It
   counts only under the new `spec.sessionSource: client` (enum
   `verified | client`, default `verified`). Under `verified` the call has
   no session. An identity that no AgentPolicy covers keeps the client's
   id: flow control, plans, approvals and grants need a policy, and what
   remains (multi-turn assessment, the credential broker's task) took the
   client's id before.

Every decision records the source in `session_source`: `claim`, `gateway`,
`key` or `client`; `unsigned` when the policy names keys and no claim came;
`client_ignored` when the client named a session the policy does not
accept. The field can be searched. A caller cannot set
`session_source` itself. Every session id is validated: 1 to 1024 bytes of
UTF-8 with no control characters. The guard removes the claim header before
it forwards a request upstream. The "downstream connection" source in
decision 1 is not implemented. Plans (`/v1/plans`) still take the session
from the body, because a plan can only narrow what a session may call.

**The claim.** A compact JWS ([RFC 7515](https://www.rfc-editor.org/rfc/rfc7515),
May 2015) signed with HMAC-SHA256.

- Header: `{"alg":"HS256","kid":K,"typ":"cigua-session+jwt"}`.
- Payload: `sub` (the agent's SPIFFE id, which must equal the caller), `sid`
  and `exp`; `exp` is required.

HMAC is used, not a signature, because both sides have it in their standard
library (Go `crypto/hmac`, Python `hmac`). The Python SDK therefore needs no
new dependency. The trade-off is that the guard holds the same key as the
hook. The checks follow RFC 8725 (February 2020):

- `alg` must be exactly `HS256`. Libraries "MUST NOT use any other
  algorithms" than the caller allows (§3.1).
- The type is explicit: "Explicit typing is RECOMMENDED for new uses of
  JWTs" (§3.11).
- `kid` must be one of the AgentPolicy's `sessionKeys` and loaded by this
  guard.
- The signature is compared in constant time, and the payload is read only
  after the signature verifies.
- `exp` allows 60 s of clock skew. RFC 7519 (May 2015, §4.1.4) allows "some
  small leeway, usually no more than a few minutes".
- `exp` may be at most `MaxClaimTTL` ahead (24 h).
- A claim may be at most 4096 bytes, and base64url is decoded strictly.

Keys are files in the directory given to `-session-keys` (Helm
`guard.sessionKeysSecret`, mounted read-only); the file name is the key id.
A key must be at least 32 bytes, the SHA-256 output length. RFC 2104
(February 1997, §3) says a key shorter than the output "is strongly
discouraged".

The Python SDK signs claims with `cigua_sdk.session.SessionSigner`. It is
configured from `CIGUA_SESSION_KEY` and `CIGUA_SESSION_KEY_ID`, signs a new
claim for each request (default `ttl` 300 s), and is passed as
`CiguaScan(session_signer=...)` or `CiguaAgent(session_signer=...).session_headers()`.
A vector built with openssl checks that the SDK and the guard agree, in
`sessionid_test.go` and in `sdk/python/tests/test_session.py`.

**`unknown_session`.** `ProvenanceView.AgentLive` holds the labels that are
live in any of the agent's sessions. It is kept by the flowstore and by the
fake behind the same contract test, and a refused record never counts. The
flow fact `unknown_session` is true when the call's own session has no live
record and the agent has live untrusted content elsewhere. `flow.rego` turns
it into a flow hit for privileged and egress classes, so the call is held
under flow approve and blocked under flow strict. A call with no session
uses the agent's shared state (the empty session), which is known once
sessionless traffic was recorded. An `unsigned` call is never in a known
session, so an agent that drops the claim cannot reach that shared state.
The fact is part of the typed
contract (`FlowInput.UnknownSession`, `tool_call_input.json`), and decisions
record it in `unknown_session`. A parent session does not make a sub-task
known: the sub-task's own session must have been seen, for example through
the user's prompt.

**Grant budgets.** `app.useOf` counts a grant's uses per (grant, agent),
plus the grant's own session when it names one; the session of the call no
longer counts. This holds for both the memory store and the kubestate
store. The field docs (`Grant.maxCalls`, `AgentGrant.maxCalls`,
`GrantUsage`) and `cigua agent grant --max-calls` say so.

**Residual risk.** Under `sessionSource: client`, decisions show
`session_source: client`, and `cigua coverage` and the console's agent
page report the policy as posture id `CG-POS-028` (medium, B238).


## Amendment (2026-12-07)

The parent session (B235) is part of the signed session claim. Claim names
come from existing standards, so a later move to Transaction Tokens is a
mapping: `txn` for the root session and a nested `act` for the parent chain
(RFC 8693). A client-named parent no longer adds its labels. Built by prompt
P7 in backlog-prompts.md.

**Built (2026-12-07).** A claim may carry `act: {"sub": PARENT_AGENT,
"sid": PARENT_SESSION}` and `txn: ROOT_SESSION`. Only the outermost `act`
counts; a nested `act` and `txn` are signed but informational (RFC 8693
§4.1 says the same of earlier actors). A parent of another agent is
accepted only when that agent's AgentPolicy names the claim's key too. A
claim without `act` still verifies, and the first openssl vector is
unchanged; a second vector with a parent is in `sessionid_test.go` and the
Python SDK tests. A parent the client names (`X-Cigua-Parent-Session`,
`parent_session`) counts under `sessionSource: client`. In a gateway or
key session it counts only for the caller's own identity, and only if the
flow store already holds live state for that identity in the parent
session (read through `ProvenanceStore`, so the memory and JetStream
stores behave the same). Everywhere else it is ignored. Decisions record
`parent_source`: `claim`, `client` or `seen` when the parent counted, and
`unsigned`, `client_ignored` or `unseen` when it did not. `/v1/plans` now
resolves its session like `/v1/toolcall`. A body session counts only under
`sessionSource: client`, and a plan without a session is refused (400).
An approver that replaces a plan names the session in the body. A
gateway or key session can still name one of its own earlier sessions as
its parent; the maintainer accepted that in D7.
