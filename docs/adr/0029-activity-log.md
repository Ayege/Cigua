# ADR-0029: Activity and decision log

- Status: Accepted
- Date: 2026-12-02

## Context

To investigate an agent, an operator needs to know what it did, why each
call was allowed or stopped, and what it was reading at the time. Findings
cover only what a detector or a policy flagged; decisions to allow were not
recorded at all. Phase 18 (detection and response) needs a session timeline
to build on.

## Decision

1. **One record, `domain.DecisionEvent`, for every decision.**
   - **Kinds:** inspection verdicts, tool-call decisions, approval requests,
     decisions and uses, grant creation and use, plan submissions,
     quarantines and releases.
   - **Each record carries:** the control that decided (ADR-0018); the
     fired ids and worst coverage status; the tool class and flow facts
     (ADR-0016); the plan, grant and approval used; and the actor for state
     changes.
2. **Recorded in core.**
   - A `DecisionLog` with a `ports.DecisionPublisher` is held by every use
     case that decides: `InspectContent`, `DecideToolCall`,
     `ApproveToolCalls`, `GrantLedger`, `PlanRegistry` and `Quarantines`.
   - Recording is best effort and never changes a decision. The audit log
     (Phase 20) remains the record that must not be lost.
3. **No content.**
   - No prompt text, no evidence and no argument values: tool-call
     arguments are kept as a `sha256:` digest, so identical calls correlate
     without storing what was sent.
   - Findings carry the redacted evidence.
4. **Transport.** On the bus as `dev.cigua.decision.v1` CloudEvents.
   - This is an internal Cigua event, not an interchange format (ADR-0020).
   - Findings stay OCSF, and decisions are exported as JSON lines or CSV.
5. **Timeline.** `GET /v1/activity?agent=&session=` returns an agent's
   decisions joined with the findings of the same requests, newest first.

## Consequences

- Every decision becomes searchable (`cigua decisions`). The volume is about
  one record per inspected message part and per tool call; retention bounds
  it.
- **Not yet joined:**
  - Inspection decisions do not carry the session until the guard passes it
    as an attribute (planned with the streaming work, G1).
  - Audit-log entries are not joined into the timeline yet.

## Alternatives considered

- **OCSF for decisions:** OCSF has no good fit for "allowed tool call with
  flow facts" today. Revisit with the OCSF upstream proposal (ADR-0020).
- **Recording in the guard adapter:** decisions also happen in the Scan API
  and the CLI. Core is the one place they all pass through.

## Amendment (2026-12-28): the guard's own refusals, and a line in the log

- **The guard records what it refuses itself.** The use cases recorded their
  decisions, but a quarantine, an unreadable body, a rate limit, MCP
  authorization, a missing credential or a part nobody could inspect was
  refused in `adapters/inbound/guard` and left a metric only. `guard.Engine`
  now writes these to the same `DecisionLog`, as `inspection` events whose
  control is `policy`.
- **Decisions that are not allow go to standard output** as JSON lines
  (`events.DecisionLines`, `-decision-log`, on by default), so an install with
  no store and no sink can say which rule refused a request. More people read
  a container's log than the store, so the line leaves out the destinations and
  the headers the event names; like the event it has no content.

## Amendment (2026-12-29): an approval keeps its decision

The approval of a held call keeps a copy of the decision (still no content) and
the identifiers of the sources its values came from, so that the person who
decides it reads the same explanation as the record page
([ADR-0016](0016-agent-information-flow-control.md), amendment 13). Sources are
not added to decision events.
