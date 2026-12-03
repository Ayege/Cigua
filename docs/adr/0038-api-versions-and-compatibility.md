# ADR-0038: API versions, compatibility and FIPS builds (Phase 14)

Status: Accepted (2026-12-03)

## Context

v1.0 needs promises users can plan on. Until now:
- every CRD was `cigua.dev/v1alpha1`, with no rule for changes;
- the plugin proto said `buf breaking` ran in CI, but no job ran it;
- no test upgraded a running install;
- no test checked the failure modes under a misbehaving detector;
- there was no FIPS story.

The maturity plan (Phase 14) asks for CRDs at `v1beta1` and then `v1`, a
stable proto, a compatibility matrix, chaos tests and FIPS build notes.

## Decision

**CRDs move to `cigua.dev/v1beta1`, with the same schema.**
- Every CRD serves two versions:
  - `v1beta1`: served and stored;
  - `v1alpha1`: served, `deprecated: true`, with a warning.
- The schemas are identical, so conversion is strategy `None`. The API server
  only rewrites `apiVersion`.
- There is no conversion webhook, and so no certificate, Service or extra
  failure point. A webhook comes only with the first schema change that is
  not a pure addition. That will be the move to `v1`, if fields change.
- controller-gen writes one version per Go package.
  `hack/crdversions` adds the deprecated copy. `TestChartCRDs` refuses a
  chart CRD that is not regenerated, or whose two schemas differ.
- Cigua writes `v1beta1`. The scheme registers only `v1beta1`, because
  controller-runtime refuses a Go type registered under two versions.
  The file loaders (CLI, CI action, guard config) accept both versions.
- The Go package keeps its name, `api/v1alpha1`, for now. Renaming it touches
  every importer, and that is a separate mechanical change (backlog B35).

**Compatibility promises from v1.0** (written up in `docs/compatibility.md`):
- **CRDs:** a served version is removed only after two minor releases with a
  deprecation warning, and never in a patch release.
- **Plugin proto:** `cigua.plugin.v1` takes additive changes only. The new CI
  job `contracts` runs `buf breaking` against the base branch. A breaking
  change goes to `v2`, and `v1` stays served for two minor releases.
- **Scan API:** `/v1/*` takes additive changes only.
- **Kubernetes:** the three newest minor versions (N-2..N) are supported.
  The `compat` workflow upgrades the previous release to the commit on each
  version (`hack/e2e/upgrade.sh`), checks old and new objects, migrates
  storage and rolls back.
- **Helm upgrades:** Helm never upgrades `crds/`. The upgrade steps apply the
  CRDs first, and the e2e does the same.

**Failure modes are tested under chaos.** `TestChaosDetectorFailureModesHold`
runs a real gRPC detector that is made slow, then erroring, then killed, then
restarted. Throughout, tool calls must block, chat must not block, every
inspection must end within 2 s, and 40 concurrent calls must stay bounded.
Detection must resume after the restart. Recovery takes up to the 30 s
health probe (ADR-0019), by design.

**FIPS 140-3:** `make build-fips` links the binaries against the Go
Cryptographic Module v1.0.0, which is CMVP certified, with `GOFIPS140`. A
binary built this way runs with `fips140=on`. `make test-fips` runs the suite
in that mode, and CI runs both. Strict `fips140=only` is not supported:
- OSCAL UUIDv5 needs SHA-1, which is not a security use;
- test fixtures use short HMAC keys.
This is backlog B37.

## Consequences

- Existing clusters keep working. Objects stored as `v1alpha1` are read at
  either version. Before a release removes `v1alpha1`, operators rewrite their
  objects and set `storedVersions` to `[v1beta1]`. The steps are in
  `docs/compatibility.md`, and the upgrade e2e runs them.
- Field names are now part of a beta API. Renames need a deprecation period.
- **Not run in this session:** the upgrade e2e and the compat workflow have
  only been checked statically. Docker did not respond, so kind could not run.
  They run in CI.
- Not covered by the matrix yet: version ranges of Envoy Gateway, Istio,
  Kyverno, OPA and Argo. The cluster e2e pins one version of each (backlog
  B36).

## Alternatives considered

- **Conversion webhook now:** it adds cert-manager or a self-signed CA, a
  Service and a new availability dependency, and with identical schemas it
  converts nothing.
- **Duplicate Go types in an `api/v1beta1` package:** this doubles the types
  and the deepcopy code for no schema difference, against DRY.
- **Go straight to `v1`:** v1 promises the field names forever. One beta cycle
  with real users comes first.
