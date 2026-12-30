# ADR-0048: A2A contexts and tasks are bound to the identity that created them

- Status: Accepted
- Date: 2026-12-07

## Context

An A2A client names earlier work by id. A message carries an optional
`contextId` and `taskId`, and `GetTask`, `CancelTask` and `SubscribeToTask`
take the task as `id` (A2A 1.0.0 specification, §4.1.4 and §9.4,
a2a-protocol.org/latest/specification, read 2026-12-07). Task ids are
"server-generated when a new task is created", and a server may accept a
context id the client chose (same source).

The specification leaves the access check to the server: "Implementations
MUST ensure appropriate scope limitation based on the authenticated
caller's authorization boundaries" (§13.1, same source). Before this ADR
the guard checked the A2A peer (`allowedPeers`, `CG-AG-005`) but not whose
task or context a request named. An agent that learned another agent's
task id could read, cancel or subscribe to that task, set a push
notification URL on it, or post into its context, unless the server
checked. Backlog record: B209 (research A26).

The guard also read A2A only by the 0.3 method prefixes (`message/`,
`tasks/`) or an `a2a` path. A 1.0.0 request such as `SendMessage` on
another path was read as MCP, so its peer was not checked either.

## Decision

1. **First use binds.** A context or task id is bound to the agent identity
   that first names it in a request the guard lets through, or in a reply to
   that identity. The ids are read from the message (`contextId`,
   `taskId`), from `params` (`contextId`, `taskId`), and from `params.id`
   for `GetTask`, `CancelTask`, `SubscribeToTask` and every 0.3 `tasks/`
   method. Replies are read at the result (0.3: a Task, a Message or a stream
   event) and one level down (1.0.0: `task`, `message`, `statusUpdate`,
   `artifactUpdate`). Ids inside message parts, artifacts and metadata are
   content, not the subject of the exchange. The proto field names
   (`context_id`, `task_id`) count too, because "Protobuf JSON parsers are
   required to accept both the converted lowerCamelCase name and the proto
   field name" (protobuf.dev/programming-guides/json, read 2026-12-07).
2. **Another identity's use is blocked.** A request that names an id bound
   to another identity is blocked before it reaches the server and reported
   as `CG-AG-005` (insecure inter-agent communication). A reply that names
   one is blocked too. The reason names the id, never its owner. A refused
   request binds none of its ids.
3. **Identity, not session.** The session id (`X-Cigua-Session`) is the
   client's (ADR-0044), so the binding records it and does not enforce it.
   The same identity may use its ids from any session. (An AgentPolicy may
   bind them per verified session since 2026-12-10, amendment 2.)
4. **Anonymous callers.** A caller without an identity binds nothing and
   cannot use a bound id.
5. **One namespace per guard.** The key is the kind and the id. It does not
   include the peer or the route: both can come from client headers
   (B57, B162), and a key that includes them could be dodged by changing a
   header.
6. **Store rules of ADR-0040.** The state is behind
   `ports.A2ABindingStore`; the memory adapter is per replica and passes
   `flowstoretest`. A binding lives 24 hours after its owner's last use. The
   store holds at most 100,000 live bindings, 10,000 per identity, and never
   evicts a live one. A full store, a limit or a store error blocks an
   exchange that names an id (fail closed).
7. **On by default.** `cigua-guard -a2a-bind=false` turns it off;
   `-a2a-max-bindings` and `-a2a-binding-ttl` set the bounds.
8. **A2A 1.0.0 method names are A2A.** The guard reads a JSON-RPC body
   whose method is one of the 1.0.0 methods as A2A on every path, so the
   peer policy and the binding apply to it.

## Consequences

- A deployment where one agent hands a task id to another identity on
  purpose (a supervisor and a worker with different SPIFFE ids) is refused.
  It needs `-a2a-bind=false` until delegation can be declared (designed in
  the 2026-12-10 amendment, not built). (Since 2026-12-11 the owner's
  AgentPolicy declares it, `spec.a2a.delegates`: amendment 3.)
- Bindings are per replica. Behind more than one replica, an exchange that
  reaches another replica is not checked against the first replica's
  bindings: the same session-affine routing as flow state applies.
  Since 2026-12-10 `-flow-store=jetstream` shares them (amendment below).
- A reply binds only when the guard inspects replies. Without reply
  inspection, the owner's next request binds the task id, so a task id that
  leaks before then can be taken first.
- Client-chosen context ids that two identities happen to share collide: the
  second is refused. Clients should use random ids; the specification says
  "Clients SHOULD NOT provide a client-generated contextId to a server"
  unless they know how it is processed (same source).
- An A2A 1.0.0 `SendMessage` on a path without `a2a` now meets the
  AgentPolicy: it needs an allow rule for the method and an allowed peer.
- `ListTasks` replies are not read for ids: the tasks a server lists are its
  scoping decision. A `ListTasks` request filtered by another identity's
  context is refused. (Replaced on 2026-12-10: a reply that lists another
  identity's task is blocked, amendment below.)

## Alternatives considered

- **Leave it to the server.** The specification already requires it, but
  the guard exists for servers that do not do it, and a refused request
  never reaches them.
- **Bind to (identity, session).** It adds no boundary, because the agent
  chooses the session, and it breaks an agent that resumes a task in a new
  session.
- **Key by peer and id.** It avoids collisions between servers, but the
  peer comes from a header (B162).

## Amendment (2026-12-08): A2A 0.3 methods by name

A2A 0.3 requests are recognized by the methods its specification defines
(§7, read 2026-12-08), not by the `tasks/` prefix: MCP 2025-11-25 defines
`tasks/result` and `tasks/list`, and the result of an MCP task read as
A2A was inspected as a reply, not a tool result. `tasks/get` and
`tasks/cancel` exist in both and still read as A2A, so their task id stays
bound, unless the route's GatewayPolicy carries MCP only. A route that
carries exactly one of the two protocols reads every JSON-RPC message as
that protocol (B60, [ADR-0015 amendment](0015-inspect-by-default.md#amendment-2026-12-08-request-formats)).

## Amendment (2026-12-10): scoped ListTasks, a shared store, declared delegation (B227)

1. **A `ListTasks` reply is scoped to the caller.** The guard reads the
   tasks a reply lists (`result.tasks`, each a Task: its `id`, `contextId`
   and the proto field names). When one of them, or its context, is bound
   to another identity, the reply is blocked and reported as `CG-AG-005`,
   as any reply that names such an id; the reason names the id, never its
   owner. Listing is not use: a listed id nobody bound stays unbound, and
   the owner's own tasks pass. A server that leaks another caller's tasks
   in a list is the case §13.1 asks servers to prevent; the guard now
   holds that line as it does for `GetTask` (`app.A2ABindings.Check`,
   `TestA2AListTasksIsScoped`). A task bound on another replica is seen
   only with the shared store (point 2).
2. **Bindings in the shared store.** With `-flow-store=jetstream`
   (ADR-0041) the bindings live in a third bucket, `<bucket>-a2a`, which
   every replica reads, so an exchange that reaches another replica meets
   the same owner. The bucket's TTL is `-a2a-binding-ttl` plus two slacks;
   the store-wide bound (`-a2a-max-bindings`) is spread over index keys of
   up to 512 entries, as for plans, and the per-identity bound has an index
   key per owner. Every write is compare-and-swap, so two identities that
   bind one id at once through two replicas get one owner. The ref is
   keyed with the deployment's HMAC key, and the owner and session, which
   `Get` must return, are encrypted with AES-256-GCM under a key derived
   from it and bound to the record's key, so the bucket holds no agent,
   session or A2A id. A lost binding fails closed (`ErrStateLost`), so
   another identity cannot take a task whose record NATS lost. During a
   key rotation a binding under the previous key still holds its id, and
   its owner's next use moves it to the current key. With `-a2a-bind=false`
   the bucket is not created. The store passes `flowstoretest.A2ABindings`
   against an embedded NATS server; `hack/e2e/flow-nats.sh` runs two
   replicas against a NATS cluster but does not use A2A ids.
3. **Declared delegation (designed, not built).** A supervisor that hands a
   task to a worker with another SPIFFE id still needs `-a2a-bind=false`.
   The design: the AgentPolicy that covers the owner lists who may use its
   ids, `spec.a2a.delegates` (SPIFFE patterns, as `allowedPeers`). A
   request or reply that names an id bound to identity A, from identity B,
   passes when a loaded AgentPolicy whose `agents` match A lists B; the
   binding keeps A as its owner, B's use does not renew it, and the
   decision records `a2a_delegated_by` with the policy name. Delegation is
   one hop: B cannot delegate A's ids on. It is declared by policy, not at
   run time by the owner, because policies come only from the policy
   namespaces (ADR-0047) while anything the owner sends at run time could
   come from an injected prompt. It needs a CRD field, the loader check,
   the operator check and the use case; the residual stays in T201.
   (Built on 2026-12-11: amendment 3.)

Reasoning items (ADR-0049) are not in the shared store yet: their port
bounds live hashes store-wide, which needs a counted index per shard rather
than the per-key leases A2A bindings use, and their key is drawn per
replica at start. That is a follow-up row. (Built on 2026-12-11,
[ADR-0049 amendment 2](0049-reasoning-items-bound-to-session.md#amendment-2-2026-12-11-items-in-the-shared-store-b227).)

## Amendment 2 (2026-12-10): binding per verified session (B236)

Decision 3 records the session and does not enforce it, because before
ADR-0044 the session was the client's choice. A session from a signed
claim, the gateway or the Scan API key's task is not, so an AgentPolicy may
now opt in to `spec.a2aBinding: session` (default `identity`, unchanged):

- An id belongs to the identity and the session that first used it. The
  same identity in another session is blocked as `CG-AG-005`, with the
  reason "belongs to another agent identity or session".
- An exchange that names an A2A id needs a verified session
  (`domain.SessionOrigin.Verified`: `claim`, `gateway` or `key`). A
  client-chosen session (`sessionSource: client`), an unsigned request or
  none at all is blocked and binds nothing.
- Listed ids (amendment 1) are checked the same way.

It fits an agent that serves several users or tasks under one SPIFFE id,
where one user's task must not be reachable from another user's session.
An agent that resumes a task in a new session must keep the session id, or
stay on `identity`. The policy is read when the exchange is checked, so a
binding made under `identity` holds the session it recorded. Built in
`app.A2ACaller` and `guard.Engine.a2aCaller`; tests
`TestA2ABindingsPerSession`, `TestA2ABindingPerSession` and
`TestAgentPolicyA2ABinding`.

## Amendment 3 (2026-12-11): declared delegation built (B227)

Amendment 1, point 3, is built as designed, with these specifics:

1. **The field.** AgentPolicy `spec.a2a.delegates` lists up to 256
   identities that may use the A2A contexts and tasks the policy's agents
   own: SPIFFE ids, or patterns as in `allowedPeers`, confined to one trust
   domain. `*`, `spiffe://*` and a trust-domain glob (`spiffe://acme*`) are
   refused, by the CRD's pattern and by `ToDomain`
   (`domain.ValidateTrustDomainPattern`), so the guard's loader and the
   operator refuse the policy. A delegate in another trust domain is named
   exactly.
2. **The policy that counts.** When an exchange names an id bound to
   identity A, from identity B, the guard reads the AgentPolicy in effect
   for A (the first loaded policy whose `agents` match A, as for every
   other AgentPolicy rule) when it checks the exchange. When that policy
   lists B, the id passes: the binding keeps A as its owner, B's use
   neither takes nor renews it, and a free id in the same exchange binds to
   B as usual. Only A's policy counts, so B's own delegates get nothing
   (one hop), and A in another session under `a2aBinding: session` is not
   its own delegate. B's own policy still applies to B: with
   `a2aBinding: session` it needs a verified session.
3. **Listed ids.** A `ListTasks` reply to B that lists A's tasks passes
   and records nothing: listing is not use.
4. **The record.** Each exchange in which B uses A's ids records one
   `a2a_delegated` decision per owner policy: action `allow`, control
   `policy`, `a2a_delegated_by` set to the policy name, the exchange's
   agent, session, route, server, direction and untrusted inputs, and
   reasons that name the ids, never their owner. Search
   `kind:a2a_delegated a2a_delegated_by:NAME`. An exchange that is refused
   for another id records only its `CG-AG-005` finding.
5. **Not built.** Run-time delegation by the owner (refused by design, see
   amendment 1), delegation of one task rather than all of A's ids, and a
   chain of delegates. A listed delegate, or whoever controls it, acts on
   every id A owns while the policy lists it (T263).

Built in `app.A2ABindings` (`Policy`, `Decisions`, `delegatedBy`,
`recordDelegated`), `guard.Engine.a2aCaller` (the exchange it records) and
`wiring.Guard.agentPolicy`. Tests: `TestA2ADelegation` (use case),
`TestA2ADelegates` (guard), `TestA2ADelegatesEndToEnd` (a loaded policy
and the decision search), `TestAgentPolicyA2ADelegates` (conversion) and
`TestCRDIdentityPatternsAgreeWithTheGoValidation` (the CRD's pattern
against the Go check).

## Amendment 3, residual decided (2026-12-17, B536)

A delegate pattern as wide as the validation allows, `spiffe://acme/*`,
gives every identity of the trust domain the policy's A2A contexts and
tasks (T263). It stays valid, because a trust domain can be the unit a
team runs, but it is now a protection risk: `app.ReviewAgentPolicy` reports
`spec.a2a.delegates` as medium (posture id `CG-POS-028`, `cigua coverage`,
the console), and so does an `allowedPeers` pattern that reaches more than
one trust domain (`spiffe://*`, `spiffe://acme*`; before only `*`). The
evidence bundle lists each policy's delegates beside its allowed peers and
counts the wide patterns in both (`a2a-delegates`, `a2a-peers`). The
review is Go (`core/app/protection.go`), as the delegation is: no Rego rule
reads `a2a.delegates`. A glob no deeper than the `ns/` of the Kubernetes
layout (`spiffe://acme/ns/*`, `spiffe://acme/ns*`) reaches every namespace,
so it counts as the whole trust domain (`domain.PatternIsWholeTrustDomain`,
audit of 2026-12-17).

## Amendment 4 (2026-12-11): shared task methods read by their task id (B364)

`tasks/get` and `tasks/cancel` exist in A2A 0.3 and in MCP 2025-11-25.
Read as A2A on every route that does not carry MCP only, an MCP server's
Task status was inspected as an A2A reply (RESPONSE, failing open by
default) instead of a tool result (failing closed). The two protocols name
the task differently: A2A 0.3 in `params.id`, MCP in `params.taskId`. On
a route that names neither or both protocols, a message with MCP's id
(`taskId` or `task_id`, in any case) and no `id` is now MCP; any other is
A2A, so a task id an A2A server would read is still bound. A message that
names both is refused: an A2A server would serve `id` and an MCP server
`taskId`, and binding one while inspecting the reply as the other would
let a client choose the weaker reading. A route that carries exactly one
of the protocols still reads every message as that protocol.

## Amendment 5 (2026-12-28): limits on a delegate, and a view of its use (B535)

A listed delegate reached every id the owner held for as long as the owner
used it, and nothing showed the use unless someone searched for it. A2A 1.0.0
has no field that says a task was handed to another client, so a limit per task
is not possible from the protocol. Three things are built instead, and an
AgentPolicy that sets none of them works as before:

1. **A view.** `a2a-delegated` (`catalog/views.yaml`) lists the
   `a2a_delegated` decisions of the last seven days on every surface. No alert
   rule is on by default; `store.alerts` can name the view.
2. **`spec.a2a.delegateTTL`**, 1m to 720h: a delegate may use an id for that
   long after it was first bound to its owner. The time runs from the binding's
   creation, on the guard's clock. The owner's use, a replayed message, the
   delegate's use, a policy reload, a key rotation and another replica of the
   shared store all keep it; only a new binding, after the old one expired,
   sets it. At the end of the time the delegate's use, in a request, a reply or
   a task list, is refused as `CG-AG-005`. The owner's own use is never held to
   it. A binding of unknown age is past any limit. The API server refuses a
   value out of bounds, and so does `ToDomain`.
3. **`spec.a2a.requireActorClaim`**: a delegate's use passes only in a session
   whose signed claim (ADR-0044) names the owner in its actor chain, as the
   parent (`act`) or an earlier actor. No new token: the guard already verified
   that chain, and accepts another agent as an actor only when that agent's
   policy names the claim's key too, so the owner's policy vouches for the hook
   that signed. A parent the client, the gateway or a key's session gives does
   not count. Under the owner's `a2aBinding: session` the actor is the owner
   in the session that holds the id. It is opt-in, because a delegate without a
   claim works today.

`POST /v1/scan/message` dropped a claim's actor chain, which `/v1/toolcall`
read. It now reads it, for this check and for the flow state of the parent, and
refuses a parent the API key may not act for, as `/v1/toolcall` does.

What this leaves: within its time, and with its claim, a delegate reaches every
id the owner holds, not the one task it was given. Each id has its own time, so
a task made late in an old context is open to a delegate for longer than the
context. Once a binding expired (24 hours after its owner's last use) the id is
free, and whoever names it first owns it, a former delegate included. With the
memory store each replica counts from when it first saw the id, and a restart
forgets it; `-flow-store=jetstream` does not.

Built in `app.A2ABindings.delegatedBy` and `app.A2ACaller.actsFor`. Tests:
`TestA2ADelegateTTL`, `TestA2ADelegateTTLOfARacingBind`,
`TestA2ADelegateActorClaim`, `TestA2ADelegateLimitsEndToEnd`,
`TestA2ACreationTimeIsShared` (jetstream), the store contract,
`TestCRDDelegateTTLAgreesWithTheGoValidation` and `TestA2ADelegatedView`.
