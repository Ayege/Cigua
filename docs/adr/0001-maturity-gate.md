# ADR-0001: Dependency maturity gate

- Status: Accepted
- Date: 2026-12-01

## Context

A security platform inherits the risk of every dependency it ships. Cigua
aims for enterprise adoption (the CNCF Sandbox aim was dropped by
[ADR-0082](0082-license-agpl-and-commercial-plan.md); the gate is unchanged, and Cigua is Apache-2.0 again since [ADR-0095](0095-apache-license-with-attribution.md)), so its runtime must be built on
projects with proven governance, security processes and longevity.

## Decision

Three tiers, enforced by `hack/maturity-gate` in CI against
`hack/maturity-gate/allowlist.txt` (the single source of truth).

**Tier A: core runtime dependencies** (anything in Cigua images or charts)

- CNCF **Graduated** by default. CNCF **Incubating** needs an ADR. **Sandbox is forbidden.**
- Approved Graduated: Kubernetes, Envoy (+ Envoy Gateway), Istio, OPA (+
  Gatekeeper, Conftest), Kyverno, Knative, Argo, KEDA, OpenTelemetry,
  Prometheus, Jaeger, Falco, SPIFFE/SPIRE, in-toto, TUF, Helm, cert-manager,
  Cilium, CloudEvents.
- Approved Incubating (each needs its own ADR before first use): Cloud
  Custodian (multi-cloud AI-SPM), Backstage (console), KServe (self-hosted
  guard models), Keycloak (OAuth token exchange for agents), NATS
  (alternative bus), Kubescape (Kubernetes hardening posture, its reports
  read out of process; added 2026-12-11, ADR-0073).
- **gRPC and protobuf** (`google.golang.org/grpc`, `google.golang.org/protobuf`):
  approved here as Incubating. They are unavoidable: the Envoy `ext_proc` API and
  the plugin contract are gRPC. Re-verify the level at cncf.io/projects.
- Foundation-governed non-CNCF allowed in core: Sigstore / cosign and OpenSSF
  model-signing (OpenSSF).
- Go project packages under `golang.org/x/` are allowed as extended stdlib.
- agentgateway and Agent Router are compatible but optional: the guard is a
  standard `ext_proc` server, so they work without code changes. Envoy AI
  Gateway left the CNCF in Sept 2026 (now Agent Router) and is not a core dependency.

**Tier B: standards**, pinned in `contracts/VERSIONS` (see ADR-0002).

**Tier C: detector plugins**, out of process only, behind the plugin contract.
Admission bar: Apache-2.0/MIT/BSD license; foundation or established-org
steward, or ≥3 maintainers from ≥2 orgs; a release in the last 6 months;
SECURITY.md; image pinned by digest, SBOM, cosign-signed (Cigua builds and
signs it if upstream does not); passes `cigua plugin verify`. Re-check
governance of tools that changed owners.

**Build-time tooling** (never shipped): buf, kubebuilder/controller-gen,
golangci-lint, goreleaser and similar, if permissively licensed and widely adopted.

### What the gate checks

- `go.mod` direct requires, and (amended 2026-12-17, B481) the modules
  `go list -deps ./cmd/cigua-guard` links; see the amendment below.
- Every `direct` line (amended 2026-12-28, ADR-0084): its one package has one
  importer and is linked into one binary.
- `deploy/helm/*/Chart.yaml` dependency repositories.
- `plugins/index.yaml` images: must be allowlisted **and** pinned by `@sha256`.
- The allowlist itself: every `A-adr` (CNCF Incubating) line must name an
  `ADR-NNNN` in its note, and `docs/adr` must have that ADR's file (amended
  2026-12-10, B406: the note was read as a comment, so an Incubating
  dependency passed with no ADR).

## Consequences

- Adding a dependency is a two-line PR (allowlist + go.mod) that reviewers can
  judge against this ADR.
- Some convenient libraries are off-limits in shipped code; build-time tools
  that need them must live outside the root module.
- CNCF levels change; the allowlist must be re-verified at each phase end.

## Alternatives considered

- **Any OSS with a permissive license**: too much supply-chain risk for a
  security product.
- **Manual review only**: does not scale and is not visible in CI.

## Amendment (2026-12-17): the guard's transitive modules (B481)

"Indirect ones are owned by the direct dependency" left the modules the
guard actually links unreviewed: 71 of the 84 modules in the guard binary are
transitive, among them `lestrrat-go/jwx`, `gobwas/glob` and `sirupsen/logrus`
(through OPA), and a dependency that adds a module, as sigstore-go would with
32 (ADR-0045 amendment 3), changed nothing the gate saw.

The gate runs `go list -deps ./cmd/cigua-guard` for each platform the guard
is released for (linux/amd64 and linux/arm64, cgo off, `GOFLAGS` and
`GOWORK` overridden, so the host's settings do not change the list) and
checks every module they print, other than this one. A module passes when it is a direct
require (checked as before), when a `go` prefix covers it (so every
`k8s.io/`, `golang.org/x/`, `github.com/prometheus/`, ... module a
Graduated project brings needs nothing new), or when the allowlist lists it.

The allowlist lists it as `linked <module> T # via <direct dependency>`, and
the module after "via" must be a direct require in `go.mod`.
We chose a list over "owned by the direct dependency" because ownership
cannot be read from `go list`, and a prefix rule for a project would admit
whatever that project adds next release: the point is that a new transitive
module fails the build until a person adds its line, which is the review. A
`linked` line matches its module path exactly (a new submodule, such as a
new `go-openapi/swag/...` package, is a new line), and a line for a module
the guard no longer links is a warning to drop it, not an error. A `go list`
that fails fails the gate. Reviewing a line means: permissive license, a
maintained project, and nothing that opens a connection or starts a process
on the request path.

Only `cmd/cigua-guard`, the process on the request path, is covered. The
other binaries (`cigua`, the worker, the operator) link more modules and are
not gated; widening the list to them is a new decision.

## Amendment (2026-12-28): a direct require of a reviewed module (ADR-0084)

A module that no foundation governs could be linked transitively (tier T) but
never required directly. [ADR-0084](0084-zstd-layers-decode-only.md) allows one,
`github.com/klauspost/compress` for its `zstd` package, through a new allowlist
kind:

`direct <package> T # ADR-NNNN: imported only by <package dir>, linked only into <cmd dir>`

The gate checks the note against the import graph of the whole repository, so
the approval covers that package, that importer and that binary, not the
module. Each further line needs its own ADR.
