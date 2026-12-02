# ADR-0003: Clean Architecture rules

- Status: Accepted
- Date: 2026-12-01

## Context

The same logic must run in a CLI, a CI action, an admission path, an inline
`ext_proc` guard and batch workers. If the logic depends on any one runtime, it
cannot be reused on the others, and the shift-left principle fails.

## Decision

- Layers: `core/domain` (entities) ← `core/ports` (interfaces) ← `core/app`
  (use cases) ← `adapters/` ← `cmd/` (wiring).
- `core/domain` imports the standard library only; `core/ports` adds
  `core/domain`; `core/app` adds `core/ports`. No k8s.io, envoyproxy, grpc,
  otel, opa or cloud SDK imports anywhere in `core/`. No cgo in `core/`.
- Nothing imports `cmd/`.
- Ports are injected through constructors; wiring is manual in `cmd/*/wire.go`.
- Entities are serialization-agnostic; presenters own every output format.
- Tests: use cases with fakes from `core/ports/fakes`; adapters with contract
  tests; drivers with e2e tests on kind.

Enforced twice, so the rule holds even without golangci-lint installed:

1. `hack/arch-lint` (stdlib-only, runs in `make ci`, self-tests against the repo).
2. golangci-lint `depguard` rules in `.golangci.yml`.

## Consequences

- Adapters carry more mapping code; that is the price of a portable core.
- A new layer or exception needs an update to both enforcers and to this ADR.

## Alternatives considered

- **DI framework (wire, fx)**: hides wiring and adds a dependency; manual wiring
  is short enough.
- **Convention without enforcement**: erodes under deadline pressure.
