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
discouraged". The key is the file's bytes without the ASCII white space
around them (space, tab, LF, VT, FF, CR), and every SDK drops the same bytes
from its key: other white space, such as U+00A0, is part of the key. Until
B483 the guard and the Go SDK also dropped Unicode white space, so a key
ending in U+00A0 gave the Python and TypeScript SDKs claims the guard
refused. The `keys` entries of `sdk/testdata/session-claims.json` pin the
rule for the guard and the three SDKs. The guard keeps it in
`internal/keyfile`, which the JetStream flow store's HMAC keys use too
(B512).

The Python SDK signs claims with `cigua_sdk.session.SessionSigner`. It is
configured from `CIGUA_SESSION_KEY` and `CIGUA_SESSION_KEY_ID`, signs a new
claim for each request (default `ttl` 300 s), and is passed as
`CiguaScan(session_signer=...)` or `CiguaAgent(session_signer=...).session_headers()`.
A vector built with openssl checks that the SDK and the guard agree, in
`sessionid_test.go` and in `sdk/python/tests/test_session.py`.

Since 2026-12-10 the Go and TypeScript SDKs sign claims too (B234):
`scanapi.SessionSigner` with `scanapi.WithSession` or `Session.Headers`, and
`SessionSigner` with the client option `session` or `sessionHeaders` in
`@cigua/scan-api`, both with the parent arguments of B235 and the
ancestors of B303 (amendment 2). All three SDKs
write the JSON compact, with sorted keys and every character outside
printable ASCII escaped (Python's `json.dumps` default), so they sign the
same bytes. The openssl vectors live in `sdk/testdata/session-claims.json`
(a session, a sub-agent's session, a grandchild's session with one
ancestor, and a session with quotes, non-ASCII and a character outside the
BMP); each SDK's tests sign them, and the Go
SDK's tests also verify them with the guard's `SessionIdentity` and check
that its limits are the guard's. The TypeScript signer uses Web Crypto
(`globalThis.crypto`, or `node:crypto`'s `webcrypto` on Node 18), so
`claim` returns a promise.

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
`GrantUsage`) and `cigua agent grant --max-calls` say so. The counters
keyed by a call's session from before are never read again; the guards'
shared-state collector deletes a counter whose session is not its grant's
once its grant is in effect on that replica (B237, ADR-0027). If replicas
briefly disagree about a policy grant's `session` during a rollout, a
replica with the new policy can delete the counter the other one still
uses, and that session's count starts again.

**Residual risk.** Under `sessionSource: client`, decisions show
`session_source: client`, and `cigua coverage` and the console's agent
page report the policy as posture id `CG-POS-028` (medium, B238).


## Amendment (2026-12-07)

The parent session (B235) is part of the signed session claim. Claim names
come from existing standards, so a later move to Transaction Tokens is a
mapping: `txn` for the root session and a nested `act` for the parent chain
(RFC 8693). A client-named parent no longer adds its labels.

**Built (2026-12-07).** A claim may carry `act: {"sub": PARENT_AGENT,
"sid": PARENT_SESSION}` and `txn: ROOT_SESSION`. Only the outermost `act`
counted; a nested `act` and `txn` were signed but informational (RFC 8693
§4.1 says the same of earlier actors). Amendment 2 (B303) makes nested
actors count and records `txn`. A parent of another agent is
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

## Amendment 2 (2026-12-10): every signed ancestor counts (B303)

The amendment above read only the outermost `act`. A grandchild therefore
did not see untrusted content the root read unless its parent had recorded
it, which it does not when the root hands the child a summary as its task.
B303 asked whether to read every ancestor (bounded) or the root through
`txn`.

**Decision: every actor of the signed `act` chain counts, at most four.**

- Each nested `act` (the parent's parent, and so on) is checked as the
  parent is: an agent and a valid session, and another identity only when
  that identity's AgentPolicy names the claim's key. Its flow state is
  read for the call, after the parent's (`domain.Lineage.Ancestors`). A
  refusal names the actor by its path in the claim (`act` for the parent,
  `act.act` for the actor before it, and so on) and, for a missing key,
  the actor's agent, so a refused earlier actor does not read as the
  parent (B474).
- RFC 8693 §4.1 calls earlier actors informational *for access control*.
  Flow control is not an access decision about the actor: it asks what
  content could have shaped the call, and every actor's session could
  have. Reading more labels only holds more calls, except explaining
  labels in `explained` mode, which come from the same signed chain as
  the parent's.
- A chain of more than four actors (the parent and three earlier ones)
  refuses the claim (403), so an ancestor is never silently left out. Each
  actor costs one flow-store lookup per tool call; four keeps a call at
  five lookups. The Python SDK refuses a longer chain before signing.
- `txn` is not read. It names a session and no agent, and flow state is
  kept per (agent, session); guessing the root's agent would read the
  wrong state. It is recorded instead.
- Decisions record `parent_agent`, `parent_session` and `root_session` (the
  claim's `txn`), all indexed, so one search finds every call of a task
  tree.

Not covered: a client-named parent carries no ancestors, and a hook that
leaves an ancestor out of the claim leaves its state out. The SDK takes the
chain from the framework (`SessionSigner.claim(ancestors=...)`,
`CiguaScan(ancestors=...)`, `CiguaAgent.session_headers(ancestors=...)`),
and `txn` defaults to the last ancestor. The Go and TypeScript SDKs sign
the same chain (`ClaimParent.Ancestors` and `Session.Ancestors` in Go,
`ancestors` in TypeScript; B234).

Tests: `TestSessionClaimActChain` (with a third openssl vector, which every
SDK signs too from `sdk/testdata/session-claims.json`),
`TestFlowClaimAncestors`, `TestScanAPIParentSession` (the decision fields).

## Amendment 3 (2026-12-10): the downstream connection, designed (B236)

Decision 1 names the gateway's downstream connection as a session source.
It is designed here and not built, because what Envoy sends can only be
checked against a live Envoy.

- **Attribute.** The ext_proc filter adds `connection.id` ("Downstream
  connection ID", a uint) to `request_attributes`, beside `source.address`
  and `source.port` (envoyproxy.io, attributes, read 2026-12-10). The guard
  reads them only from the authenticated gateway (ADR-0042), as it reads
  `xds.route_name`.
- **The id.** `connection.id` is unique within one Envoy process only: it
  starts again after a restart and repeats across gateway replicas. The
  session id is therefore `conn:` and the hex of an HMAC under a key the
  guard holds over the gateway's ext_proc peer id, `xds.node` (which
  identifies the Envoy instance), `connection.id`, `source.address` and
  `source.port`. Two connections collide only when all of them match.
- **Opt in and order.** `cigua-guard -session-from-connection` turns it on.
  It ranks after the gateway header and before the key's task binding,
  records `session_source: connection`, and counts under
  `sessionSource: verified` as a verified origin.
- **What it means.** One session per downstream connection. A pool or an
  HTTP/2 connection that several tasks share merges them, which taints more
  and holds more; one task spread over several connections splits, and its
  new sessions meet `unknown_session` after untrusted content. Neither lets
  an agent name another session. A proxy that pools connections in front of
  the gateway merges the tasks of each agent behind it; identities stay
  apart. It fits agents that hold one connection per task, such as a
  WebSocket or a streaming A2A client.
- **Before building.** Check on Envoy 1.40 and Envoy Gateway (in
  `hack/e2e/gateway-inputs.sh`) that `connection.id` and `xds.node` reach
  ext_proc and in what form, and whether Envoy Gateway's
  EnvoyExtensionPolicy can ask for them.

Under AgentPolicy `a2aBinding: session` (ADR-0048 amendment 2) A2A ids use
the verified session too.

### Checked against live gateways (2026-12-29)

A probe ext_proc server logged what arrived. Kubernetes 1.37.0 for Envoy
Gateway.

| Attribute | Standalone Envoy 1.40.2 | Envoy Gateway v1.10.1 (Envoy 1.40.2) |
|---|---|---|
| `connection.id` | a number, the same for every request of one connection | the same |
| `source.address` | a string, `ip:port` (the port is part of it) | the same |
| `source.port` | a number | the same |
| `xds.node` | the whole Node message as protobuf text, 82,235 bytes on every request; it names the instance only with `--service-node`, and without it two replicas of one build send the same string | refused: an `EnvoyExtensionPolicy` takes `connection.`, `source.`, `destination.`, `request.`, `response.`, `upstream.` and `xds.route_` attributes only |

So the design does not hold as written: the Envoy instance cannot come from
`xds.node`. Envoy Gateway does start Envoy with
`--service-node $(ENVOY_POD_NAME)`, but no policy can ask for it. Without an
instance, two gateway replicas give one id to two connections when both have
the same `connection.id` and the same client address and port. The source is
not built. Open choice: take the instance from the address of the ext_proc
gRPC peer (the Envoy pod, seen by the guard itself, no attribute), or accept
that collision.

## Amendment 4 (2026-12-29): the Envoy instance is the ext_proc peer

Amendment 3 took the Envoy instance from `xds.node`. The check above shows
that Envoy Gateway v1.10.1 refuses the attribute and that standalone Envoy
1.40.2 sends 82,235 bytes of it on every request. The maintainer chose the
address of the ext_proc peer instead of accepting collisions across
replicas. Built behind `cigua-guard -session-from-connection`, off by
default.

- **Instance.** The IP address of the gRPC peer of the ext_proc stream,
  without its port (one Envoy opens several gRPC connections), IPv4-mapped
  addresses read as IPv4. `unix` on a Unix socket. The guard sees it
  itself, so no header or attribute a client can reach decides it.
- **Id.** `conn:` and a SHA-256 over the instance, `connection.id`,
  `source.address` and `source.port`, each with its length. Amendment 3
  said an HMAC under a key the guard holds; a plain hash is used. A client
  cannot submit this id under a verified source, so a key protected nothing,
  while every guard replica and restart must derive the same id: a
  per-process key would split a session between replicas of a shared flow
  store, and a rotated key would split it on rotation. What a plain hash
  gives up: a reader of decision events can find the client address by
  trying addresses, which the gateway's access log holds anyway.
- **Where it applies.** Only on a stream of the authenticated gateway
  (ADR-0042), after a signed claim and the gateway header and before the
  key's task binding and a client's id. Not for an AgentPolicy with
  `sessionKeys`: a request that drops its claim stays `unsigned`, since an
  agent opens a new connection when it likes. A missing instance,
  `connection.id` or `source.address` gives no connection session.
- **Parents.** A parent the client names counts as in a gateway or key
  session.

**What it does not give.** The source is a session the agent cannot *name*,
not one it cannot *leave*. Amendment 3 said a split task's new sessions
meet `unknown_session`; that holds only until the new session has traffic
of its own (decision 2 counts such a session as known). A hijacked agent
that controls its connections can reconnect, send a prompt, and then act on
values it kept in its own memory. Without the flag, an agent with no session
keeps one state for all its traffic, which is coarser and does not have
this gap. So the source is for agents that do not control their connections;
signed claims are the answer for the rest.

Also not covered: Envoys that reach the guard from one address (NAT, a
proxy or sidecar between them, loopback) are one instance; an Envoy
restarted with a reused address repeats `connection.id`s, so a repeat of
the client address and port too would join the earlier session; ambient
waypoints were not measured.

Tests: `TestConnectionSessionNamesTheEnvoyInstance`,
`TestConnectionSessionNeedsEveryPart`, `TestConnectionSessionOrder`,
`TestSessionParent` (a connection session's parent).

### Checked against live gateways (2026-12-29)

`hack/e2e/gateway-inputs.sh` with the flag, on a 2-CPU AWS machine
(Kubernetes 1.37.0 on kind). Standalone Envoy 1.40.2 and Envoy Gateway
v1.10.1: two requests of one connection had one `conn:` session and another
connection another. With two Envoy Gateway proxies, each proxy's session id
equalled the hash computed from that proxy pod's address, the
`connection.id` found by search (3 and 38) and the client's address and
port, so the instance the guard sees is the proxy pod. The collision of
two replicas with one `connection.id` and one client port cannot be set up
on a live Envoy; `TestConnectionSessionNamesTheEnvoyInstance` covers it.
