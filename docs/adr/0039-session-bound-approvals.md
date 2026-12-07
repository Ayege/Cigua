# ADR-0039: Session-bound approvals and standing denials

- Status: Accepted
- Date: 2026-12-04

## Context

An approval authorized one identical call: same agent, server, tool and
canonical arguments. The session was not part of that identity. Two tasks of
one agent that made the same call shared one approval, so a human who
approved the call in one task also approved it in the other, and a decision
event did not say which task it was for. An evaluation that runs many tasks
per agent identity (AgentDojo) would count one approval for several tasks.

A denied call could be retried at once: the retry created a new pending
approval, and the agent could ask again and again until a tired approver
said yes (approval fatigue). The evaluation harness also needs a way to read
one approval without listing all of them, and store failures on the
tool-call path left the verdict held with no reason.

## Decision

1. **Approvals bind to the session.** `CallHash` adds the session id when
   the call has one. A call without a session keeps the hash it had before,
   so approvals already stored (in memory or as `ToolApproval` resources)
   stay valid. `Approval.Session`, the `ToolApproval` spec and the Scan API
   approval object carry the session; the `approval_decided` event does too.
2. **A denial stands.** When a human denied a call, the same call (same
   hash, so the same session) is blocked at once for the approval TTL after
   the denial (default 1 h), and no new approval is requested. The verdict
   names the denial and the approval id. Another session, or the same call
   after the TTL, is asked again.
3. **`GET /v1/approvals/{id}`** answers one approval with its state now, with
   the same scope rule as the list: a key bound to other agents gets 404.
4. **Store failures are named.** A failed approval read or write on the
   tool-call path keeps the call held, adds the error to the reasons and is
   counted in `cigua_approval_store_errors_total{op}`.
5. **Limits are flags.** `cigua-guard -approval-max-pending` (default 100)
   and `-approval-retention` (default 24 h).

## Consequences

- An approval in one task never covers another task of the same agent; an
  agent that sends no session keeps the old behavior (one hash per agent
  and call).
- Retrying a denied call no longer reaches the approver. An approver who
  denied by mistake approves a new request after the TTL, or the agent uses
  another session.
- Harnesses wait for one decision with `GET /v1/approvals/{id}` instead of
  polling the list.

## Alternatives considered

- **Always add the session to the hash, even when empty:** would orphan
  every stored approval on upgrade.
- **A denial that lasts until the approval's own expiry:** a denial made
  near the end of a request's hour would stand for minutes only. The TTL
  runs from the decision instead.
- **A denial that covers every session of the agent:** blocks legitimate
  later tasks that make the same call for a reason the approver never saw.

## Update (2026-12-07): verified sessions

The session an approval and a denial bind to is whatever session id the
request carries. Until [ADR-0044](0044-session-identity.md), the agent
chose it, so "the agent uses another session" also let a hijacked agent
step around a denial. Since ADR-0044 the session id comes from a claim the
SDK hook signs, from the gateway or from the Scan API key's task binding.
The client's own id counts only under `sessionSource: client`. A denial
therefore stands for the agent's real task. A call without the claim that
a policy with `sessionKeys` expects has no session, so it carries the
call's pre-session hash; flow control holds it as `unknown_session` once
the agent has read untrusted content. The hashes and the stored approvals
are unchanged.
