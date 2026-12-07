# core

The engine, stdlib only (ADR-0003).

- `domain/`: entities and value objects. `CapField` caps a request value
  before it enters a record (B174), and `Finding`, `DecisionEvent` and
  `AuditRecord` have `Capped()`, which the core sinks call.
  `ParseEgressDestination` reads an egress allowlist entry, plain or scoped
  to a path and query (ADR-0016 amendment 4), and `ToolClass.WritesTo`
  names the arguments a tool writes to (amendment 5).
- `ports/`: interfaces the use cases need (including `ProvenanceStore` and `PlanStore` for flow state, ADR-0040, `A2ABindingStore` for the owners of A2A contexts and tasks, ADR-0048, and `ReasoningItemStore` for the encrypted reasoning items issued per agent, session and model, ADR-0049); `ports/fakes/`: in-memory fakes for tests, with error injection for the fail-closed paths.
- `app/`: use cases, shared by every surface. `app/unicode_tables.go` is generated from the Unicode data by `hack/unicodegen` (`go generate ./core/app`); do not edit it by hand.

The stdlib-only rule is enforced by `hack/arch-lint` and depguard.
