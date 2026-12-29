# ADR-0040: Flow state and plans behind ports; a typed policy contract

- Status: Accepted
- Date: 2026-12-04

## Context

Information-flow control (ADR-0016) and plan conformance (Phase 17.6) kept
their state in maps inside the use cases. The AgentDojo readiness review
found four problems with that:

- a session's value set stopped growing at 20,000 values without saying so,
  so padding a tool result hid the payload behind it (F25);
- sessions were evicted by insertion order, and an evicted session read as
  clean (F26);
- nothing could fail: there was no error to fail closed on, and no way to
  move the state to a shared store later;
- the Rego input was a hand-built map. A renamed field on either side turned
  a rule off without an error, and the bundle was compiled on the first
  request, so a broken rule surfaced only then.

## Decision

1. **Ports.** `ports.ProvenanceStore` keeps, per (agent, session), keyed
   hashes of values under three labels (untrusted, explains, definition)
   with a TTL per label. `ports.PlanStore` keeps plans with limits in all
   and per agent. Extraction, canonicalization and hashing stay in the
   core; a store only keeps hashes (SEC-08).
2. **Bounded, never silent, never evicting.** A full value set keeps what it
   has and reports the label as saturated; the core then taints every
   argument. A store full of live sessions or plans refuses a new one
   (`ports.ErrCapacity`); it never evicts a live entry. Expired entries make
   room.
3. **Fail closed in the core.** A record error on untrusted content blocks
   the content; on user input it adds a reason. A lookup error marks the
   call untrusted, tainted and unexplained (`store_error`). A plan that
   cannot be read is an empty plan. Every store error is counted
   (`cigua_flow_store_errors_total{op}`) and named in the decision event
   (`provenance_error`).
4. **Keyed hashes.** Value hashes are HMAC-SHA256 under a key drawn when
   the guard starts, so they mean nothing outside the process. A shared
   store needs a per-deployment key (ADR-0041).
5. **Memory adapters first.** `adapters/outbound/flowstore` implements both
   ports in process memory (`-flow-max-sessions`, `-flow-max-values`, a
   store-wide value bound). `flowstoretest` is the contract every
   implementation must pass. State stays per replica: the Helm value
   `guard.flowRouting` records whether sessions are routed to one replica,
   and the install notes warn when it is not set with more than one.
6. **A typed policy contract.** The tool-call rule's input is
   `app.ToolCallInput` and its output `app.ToolCallOutput`. The JSON Schema
   `policies/schemas/tool_call_input.json` is generated from the type
   (drift test); `agent.rego` names it in a package METADATA annotation and
   the OPA adapter compiles the bundle with it, so a rule that reads a field
   the schema lacks fails to compile. A test decodes the rule's output with
   unknown fields disallowed. The bundle is compiled once at load and the
   use-case rules are prepared there.

## Consequences

- Padding past the bound holds calls instead of hiding values; a flood of
  sessions blocks the new session's untrusted content instead of clearing
  another session.
- A shared backend is an adapter behind the same contract, not a rewrite.
- The other rules (runtime, admission, CI, posture, bench, red team) keep
  untyped inputs for now (B140). Since 2026-12-10 admission, CI and red
  team are typed too (amendment below), and since 2026-12-11 bench
  (amendment 2). Runtime and posture are typed since 2026-12-28
  (amendment 3), so every rule the use cases query is.
- Policy load is slower once (one compile with type checking) and the first
  request is faster.

## Alternatives considered

- **Keep the maps and fix the bounds in place:** fixes F25 and F26, but
  leaves no failure path and no way to share state.
- **A Rego-side input check (`object.get` with defaults):** the previous
  state; it hides drift instead of failing on it.

## Amendment (2026-12-10): admission and the gates are typed (B140)

The admission rule took a hand-built map, and a nil Go slice in it reached
Rego as null: `count(null)` is undefined, so `cigua admit` denied every
artifact without a reason (B395). A typed input would not have stopped the
null by itself (a nil slice marshals as null whatever its type), but it puts
the lists in one place where they are made non-nil, and a schema that
fails the rule's compile when it reads a field the Go side does not send.

1. `cigua.admission` takes `app.AdmissionInput`
   (`policies/schemas/admission_input.json`), `cigua.ci` takes
   `app.CIGateInput` (`ci_gate_input.json`) and `cigua.redteam` takes
   `app.RedTeamGateInput` (`redteam_gate_input.json`). Each rule names its
   schema in a package METADATA annotation, `opa.InputSchemas` registers
   the types, and the drift test regenerates and compares the schemas, as
   for the tool-call rule. The use cases convert the typed input with the
   same `inputMap` the tool-call rule uses (numbers stay `json.Number`),
   through `decideTyped`.
2. The gates share `app.ProfileInput`. The runtime rule still takes a map,
   built on every inspection; its profile map is built straight from the
   profile, so the hot path makes no typed copy first, and a test keeps the
   two the same.
3. `admission.rego` keeps reading a missing or null list as empty (B395):
   the type check covers what the rule reads, not the values a caller
   sends, and a Rego test or another caller can still send null.
4. Not typed yet: the runtime rule (its input carries an optional session
   block and is built on the hot path), posture (asset `properties` are
   open, and custom posture rules read them by name) and bench. Each needs
   the same steps. (Bench is typed since 2026-12-11: amendment 2.)

Tests: `TestTypeCheckRejectsUnknownInputField` (one subtest per typed
package, failing before the annotations), `TestSchemasMatchTypes`,
`TestProfileInputMatchesItsType`, and the use-case tests decode the inputs
their fake rules receive into the typed contracts.

## Amendment 2 (2026-12-11): the Bench gate is typed (B140)

`cigua.bench` takes `app.BenchGateInput`
(`policies/schemas/bench_gate_input.json`) the same way: a package METADATA
annotation names the schema, `opa.InputSchemas` registers the type, and
`GateBench.Gate` converts it through `decideTyped`. The input is the
candidate scorecard and the optional baseline (`app.ScorecardInput`: the
detector, version, suite, sample and error counts, the error rate, the p95
latency in milliseconds and the scores by detection id), and the limits
(`app.BenchLimitsInput`: a zero limit takes the rule's default; targets by
detection id, a zero target not checked). The fields and their names are
the ones the map carried, so the rule did not change; its numbers now reach
it as `json.Number`, as for the other typed rules.

Still not typed: the runtime rule, which needs its cost on the inspection
path measured first (point 2), and posture (point 4).

Tests: `TestTypeCheckRejectsUnknownInputField/cigua.bench` (failing before
the annotation), `TestSchemasMatchTypes` (failing before the schema) and
`TestGateBenchInput`, which decodes the input the fake rule receives into
`app.BenchGateInput` with unknown fields refused.

## Amendment 3 (2026-12-28): the runtime and posture rules are typed (B140)

`cigua.runtime` takes `app.RuntimeInput` (`policies/schemas/runtime_input.json`)
and `cigua.posture` takes `app.PostureInput` (`posture_input.json`). As for the
other rules, a package METADATA annotation names the schema,
`opa.InputSchemas` registers the type and the drift test compares the two. No
rule and no field changed: the input is the JSON it was.

1. **No JSON round trip.** The runtime input is built on every inspection, and
   `inputMap` would add its cost to each. `RuntimeInput.asMap` converts the
   struct to the map directly. A test sets every field of the type and
   compares `asMap` with `inputMap`, so a field added to one and not the
   other fails.
2. **Posture is converted directly too**, not with `inputMap` as planned. JSON
   replaces bytes that are not UTF-8, which a file name, and so an asset id,
   can hold: the violation then named an id no asset has, and the finding
   lost its asset.
3. **What stays open.** Content attributes and asset properties are string maps
   a custom rule reads by any name. `session` is optional. OPA's type checker
   does not look below an open map, so a wrong field of a profile rule
   (`input.profile.rules[id].x`) is still not caught.
4. **The runtime profile is its own type.** `RuntimeProfileInput` leaves out
   `action_set` and `severity`, which only the file gate reads. The runtime
   map never carried them; the test that was to keep the two profiles the same
   (amendment 1, point 2) used a profile without rules and did not show it.
   Its replacement has rules, and names the two fields.

A custom rule added to `cigua.runtime` or `cigua.posture` with `--policy-dir`
that reads an input field these types lack now stops the policy load. Before,
the field was silently undefined.

Tests: `TestTypeCheckRejectsUnknownInputField` for both packages (failing
before the annotations), `TestTypeCheckKeepsOpenFields`, `TestSchemasMatchTypes`,
`TestInputAsMapMatchesItsType`, `TestRuntimeProfileMatchesTheGates`,
`TestPostureKeepsAnIDThatIsNotUTF8`, and
`TestRuntimeAndPostureInputsAreGolden`, whose golden file was written before
the change.
