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

## Amendment (2026-12-04): typed policy contracts and stores behind ports

- A Rego rule the core calls may have a typed contract: input and output
  structs in `core/app` with standard-library JSON tags only. The JSON
  Schema the type checker uses is generated from them in
  `adapters/outbound/opa` and committed under `policies/schemas/`; the core
  never imports OPA or a schema library ([ADR-0040](0040-flow-state-behind-ports.md)).
- State a security decision reads (flow provenance, declared plans) sits
  behind a port with a memory adapter and a shared contract suite in the
  adapter package (`<adapter>test`). The core owns hashing, extraction and
  every fail-closed rule; an adapter stores and reports, nothing more.
- Provenance labels are decided in the core
  ([ADR-0016](0016-agent-information-flow-control.md), amendment of
  2026-12-04). `hack/arch-lint` rejects a non-test file under
  `adapters/inbound` or `adapters/present` that names the labeling API or a
  label or flow-state type, and both enforcers reject an import of the flow
  store there. depguard checks imports only, so the name check is in
  arch-lint alone.

## Amendment (2026-12-11): test helpers stay in tests (B432)

The in-memory fakes of the ports (`core/ports/fakes`), the test credentials
(`credtest`) and the store contract suites (`flowstoretest`,
`sessionstoretest`) exist for tests. A production package that imported one
would ship a fake store or a fixed key, so the rule is no longer checked by
hand: `hack/arch-lint` rejects a non-test file that imports one, anywhere in
the tree (hidden directories, `testdata`, `vendor` and `node_modules` are
skipped), except inside the helpers themselves (a contract suite runs over
the fakes). The list of helpers is `testHelpers` in `hack/arch-lint`; a test
fails when a listed helper no longer exists, and a new helper package is
added there. depguard mirrors it (`no-test-helpers` in `.golangci.yml`),
and a test fails when the two lists differ.

## Amendment (2026-12-28): `internal/` imports only the standard library

A package under `internal/` holds code that two or more adapters, presenters
or binaries share. One that imported another package of this module could
close an import cycle or pull an adapter into every user of a small helper,
so the rule `internal/README.md` states is now
enforced: a package under `internal/` other than `wiring`, the shared
composition root, imports the standard library and no other package of this
module, third-party modules included. `hack/arch-lint` checks every file
there, tests too (an external test may import its own package). depguard
mirrors it for the non-test files (`internal-stdlib-only` in
`.golangci.yml`), and a test fails when its files or allowed list differ.
There is no gRPC exception: the shutdown drain that needs gRPC is in
`sdk/go/pluginserve`, which a plugin module can import.

