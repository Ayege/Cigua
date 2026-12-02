# core

The engine, stdlib only (ADR-0003).

- `domain/`: entities and value objects.
- `ports/`: interfaces the use cases need; `ports/fakes/`: in-memory fakes for tests.
- `app/`: use cases, shared by every surface.

Empty in Phase 0; filled in Phase 1. Enforced by `hack/arch-lint` and depguard.
