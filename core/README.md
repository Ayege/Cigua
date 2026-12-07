# core

The engine, stdlib only (ADR-0003).

- `domain/`: entities and value objects. `CapField` caps a request value
  before it enters a record (B174), and `Finding`, `DecisionEvent` and
  `AuditRecord` have `Capped()`, which the core sinks call.
- `ports/`: interfaces the use cases need (including `ProvenanceStore` and `PlanStore` for flow state, ADR-0040); `ports/fakes/`: in-memory fakes for tests, with error injection for the fail-closed paths.
- `app/`: use cases, shared by every surface.

The stdlib-only rule is enforced by `hack/arch-lint` and depguard.
