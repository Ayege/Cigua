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
   The same identity may use its ids from any session.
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
  It needs `-a2a-bind=false` until delegation can be declared.
- Bindings are per replica. Behind more than one replica, an exchange that
  reaches another replica is not checked against the first replica's
  bindings: the same session-affine routing as flow state applies, and a
  shared store (as ADR-0041 proposes for flow state) is future work.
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
  context is refused.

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
