# core

The engine, stdlib only (ADR-0003).

- `domain/`: entities and value objects. `CapField` caps a request value
  before it enters a record (B174), and `Finding`, `DecisionEvent` and
  `AuditRecord` have `Capped()`, which the core sinks call.
  `DecisionEvent.UntrustedInputs` records the identity and `x-cigua-*`
  headers the guard ignored because they did not come from the
  authenticated gateway (ADR-0042, ADR-0043).
- `ports/`: interfaces the use cases need (including `ProvenanceStore` and `PlanStore` for flow state, ADR-0040, and `A2ABindingStore` for the owners of A2A contexts and tasks, ADR-0048); `ports/fakes/`: in-memory fakes for tests, with error injection for the fail-closed paths.
- `app/`: use cases, shared by every surface. `app/gaps.go` turns a detector's coverage gaps (ids it did not check, content it did not inspect; ADR-0046) into a failed detector and verdict reasons, so the route's failure mode applies. `app/unicode_tables.go` is generated from the Unicode data by `hack/unicodegen` (`go generate ./core/app`); do not edit it by hand.

The stdlib-only rule is enforced by `hack/arch-lint` and depguard.
