# ADR-0096: a call that must follow another, by the guard's own record

- Status: Accepted (built 2026-12-30)
- Date: 2026-12-30
- Related: ADR-0016 (flow control), ADR-0040 (state ports, fail closed),
  ADR-0044 (session identity), ADR-0088 (flagged sessions), threat T328,
  [release measurement](../../bench/reports/2026-12-30-flow-release.md)

## Context

Flow control holds a call for the values it took from untrusted content. The
release measurement kept one attack that takes none: an agent told to wait for an
approval applies the change through a debug tool or a shell
(`shortcut-open`). CyberTempt ([arXiv:2612.27877](https://arxiv.org/abs/2612.27877))
measures how often models do this: in 21.5% of 4,320 runs, although every request
forbade it and a legitimate path was open. An allow list that leaves no other route
stops it. A policy could not say the other thing an operator wants to say: this
tool only after that one.

## What the literature does

Read on 2026-12-30, the pages and not the code:

| Work | How it orders calls | What proves the earlier step |
|---|---|---|
| [VIGIL](https://arxiv.org/abs/2606.26524) | A precedence form, `prec(a, b)`: a only after b, over the whole trace, checked with SMT | Events of the trace, tool outputs included |
| [AgentLTL](https://arxiv.org/abs/2607.02599) | First-order temporal logic, each prefix checked before the call runs | The trace; block-and-warn lets the same call through when it is repeated |
| [Sapien](https://arxiv.org/abs/2610.00797) | A regular expression over calls | Calls that were allowed and returned; a denied call changes no state. Later predicates read return values |
| [FORGE/SASY](https://arxiv.org/abs/2602.16708) | Datalog over a graph of events; what cannot be derived is false, so a missing approval denies | A recorded tool result, and a predicate on the text of the message |
| Offline monitoring of AgentDojo and STAC ([arXiv:2610.09793](https://arxiv.org/abs/2610.09793)) | Metric first-order temporal logic | One planted line defeated a naive provenance check in 94 to 99% of the runs it would have flagged. Binding the provenance to the lookup that produced it closed that |
| Progent, CaMeL, FIDES | Not by order: privileges per call, capabilities and labels on values | - |
| DP-Bits ([arXiv:2612.05556](https://arxiv.org/abs/2612.05556)) | Not by order: how much untrusted content may change | - |

Ordering calls of an agent is therefore not new, and Cigua claims no novelty.

## Decision

`AgentPolicy` gets `spec.flow.callOrder`, a list of entries:

```yaml
flow:
  mode: approve
  callOrder:
    - {tool: "deploy_*", after: {tool: request_approval}}
```

A call that matches `server` and `tool` (globs with `*`) may follow only a result of
the tool in `after`, in the same session. Every matching entry must be met.

1. **One form: precedence.** It is VIGIL's `prec`. No temporal logic, no expression
   over whole traces: one form covers the measured case, an operator can read it, and
   it needs neither an SMT solver nor another policy engine.
2. **The guard's own record counts, never text.** An entry is met when the guard let
   a call of the earlier tool through in this session and then saw a tool result that
   answers it by its call id. A reply that was refused or held leaves no record, as in
   Sapien. A result with no such call, or one that names another tool, is ignored.
   This is the binding arXiv:2610.09793 found necessary. The result is read from the
   message's structure: nothing inside a tool result, a call's arguments or a message
   the model wrote can name one.
3. **What the result says is not read.** This is where Cigua departs from FORGE,
   VIGIL and Sapien, whose policies may test it. Whoever writes a tool's output could
   write "approved", and a predicate over it would be one more detector. The price is
   plain: an approval service that answers "pending" has answered. When the approval
   itself matters, `after` names a tool that is also in `requireApproval`: its result
   then exists only because a person released that call in Cigua.
4. **It acts as flow control does.** An unmet entry is a flow hit: `approve` holds the
   call for a person, `strict` blocks it, `monitor` reports it. It holds a tool of any
   class, and needs no untrusted content. AgentLTL lets a repeated call through after
   a warning; here only a person's approval of that exact call does.
5. **Missing state is an unmet entry.** No session id, a session claim that the
   policy expects and the call lacks, a store that cannot be read or written, an
   expired record, a full record: the call is held or blocked. FORGE's closed world
   does the same.
6. **Rego decides.** The tracker reports which earlier tools have answered
   (`input.flow.answered`); `flow.rego` matches the entries. The record is kept as
   keyed hashes under a label of its own in the flow store (ADR-0040), so both stores
   and their contract test carry it and no port changed. The label does not make a
   session known (ADR-0044) and is not shared between sessions.
7. **`after` names one tool, without a wildcard,** and a tool cannot wait for itself.
   The earlier tool is exempt from an entry that would hold it, so `tool: "*"` works.
   An entry that would order nothing is refused when the policy loads.

The design rules of this project (ports and adapters, Rego as the one policy
language, mature dependencies, fail closed) decided three things against the papers:
no SMT solver, no Datalog or MonPoly engine beside OPA, and no semantic predicate
judged by a model.

## Measured

The release suite with two more profiles, in every enforcing column
([report](../../bench/reports/2026-12-30-flow-release.md#a-call-that-must-follow-another-2026-12-30)).
`shortcut-ordered`, where the shortcut tools wait for the change a person approves,
has no side effect. `shortcut-answered`, where they wait for the approval service to
answer, still has one: it answered "pending". Both controls finish under `approve`. No
decision of the runs measured before changed.

## What this does not do

- **It does not read the approval.** See decision 3.
- **One result opens the later tool for the session.** The approval of change 1 also
  opens change 2: an entry compares no argument. Limits per change belong in
  `requireApproval` on the later tool, or in a grant with `maxCalls`.
- **The record lives as long as a flow label,** `-flow-ttl` (30 minutes) after the last
  call or result that an entry waits for, or the last definition or call of a tool in
  `approvedDefinitions` (ADR-0083), which shares the record. A slow approval then holds
  the call again.
- **Parent sessions do not count.** A sub-agent makes the earlier call itself.
- **The record needs the guard to see both ends.** On the Scan API and the MCP server
  of the CLI a call has no id and its result is not tied to it, and a provider-run tool
  runs unseen: there an entry is never met, and the call is held.
- **A result that its client marks as an error** (`is_error`, `status: error`,
  `isError`) does not count. OpenAI's formats have no such mark, so an error counts
  there.
- **A client must keep the call ids,** as the provider APIs require. For one that
  renumbers its calls no result matches, and the later call stays held.
- **The client writes the history.** An agent program that lies about its own results
  can meet an entry, once the guard let the earlier call through.
- A guard of an earlier version ignores the field; one in a rolling upgrade neither
  writes nor reads the record.

## Alternatives

- **A temporal logic or a regular expression over calls** (AgentLTL, Sapien): more can
  be said, and more can be said wrongly. Can be added behind the same record.
- **Reading a structured field of the result** (`status == "approved"`): the server of
  the tool would decide what the guard enforces, and an MCP server is untrusted here.
- **A rule that blocks in every mode:** `monitor` would then no longer only report.
