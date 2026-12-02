# core

The engine, stdlib only (ADR-0003).

- `domain/`: entities and value objects.
- `ports/`: interfaces the use cases need; `ports/fakes/`: in-memory fakes for tests.
- `app/`: use cases, shared by every surface.

The stdlib-only rule is enforced by `hack/arch-lint` and depguard.
