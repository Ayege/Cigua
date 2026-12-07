# core

The engine, stdlib only (ADR-0003).

- `domain/`: entities and value objects.
- `ports/`: interfaces the use cases need (including `ProvenanceStore` and `PlanStore` for flow state, ADR-0040); `ports/fakes/`: in-memory fakes for tests, with error injection for the fail-closed paths.
- `app/`: use cases, shared by every surface. `app/unicode_tables.go` is generated from the Unicode data by `hack/unicodegen` (`go generate ./core/app`); do not edit it by hand.

The stdlib-only rule is enforced by `hack/arch-lint` and depguard.
