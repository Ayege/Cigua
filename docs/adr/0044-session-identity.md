# ADR-0044: Session identity the agent cannot choose

- Status: Proposed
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
