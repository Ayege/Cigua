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
  ([ADR-0066](0066-v1-crds.md) plans `v1` with the same schema, so it needs
  none, and designs the webhook for the first version that differs.)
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
This is backlog B37. (Supported since the 2026-12-10 amendment below.)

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
  B36). (Added by the 2026-12-10 amendment on component versions.)

## Alternatives considered

- **Conversion webhook now:** it adds cert-manager or a self-signed CA, a
  Service and a new availability dependency, and with identical schemas it
  converts nothing.
- **Duplicate Go types in an `api/v1beta1` package:** this doubles the types
  and the deepcopy code for no schema difference, against DRY.
- **Go straight to `v1`:** v1 promises the field names forever. One beta cycle
  with real users comes first.

## Amendment (2026-12-08): refusal statuses by kind (B314)

The Scan API mapped each refusal of a use case to a status in its own table
row, so a new refusal needed a row by hand and one that was missed answered
a retryable 503. The "self" rules had three statuses: an agent approving
its own call or granting itself got 403, an agent quarantining itself 400,
a reporter reviewing their own case 409.

- **Kinds.** `core/domain` names five error kinds: `ErrInvalid`,
  `ErrForbidden`, `ErrNotFound`, `ErrConflict` and `ErrExpired`. Each
  specific error of the use cases (and `ports.ErrConflict`) is declared
  with `domain.Refusal(kind, text)`: its text is unchanged, it is of its
  kind, and `errors.Is` on the specific error still works. The kinds live
  in the domain, not in `core/app`, because the lifecycle errors
  (`domain.ErrApprovalTransition`, `ErrFeedbackTransition`,
  `ErrApprovalExpired`) and `ports.ErrConflict` must wrap them, and those
  packages may not import `core/app`. Errors that never become one of
  these statuses keep no kind: the approval cap and denial (tool-call
  verdict reasons), `ErrPlanLimit` (429) and `ErrTooBroad` (422).
- **One mapping.** `httpapi.refuse` maps the kind: 400, 403, 404, 409 and
  410. An error of no kind is a failure: 503 with `Retry-After`.
- **Acting on yourself is 403** on every route. The request is well formed
  (not 400), the record exists and its state allows the change (not 409);
  what refuses it is who asks, which is what 403 says (RFC 9110, 15.5.4:
  the server understood the request and refuses to fulfil it). It is also
  what the most sensitive of the four, self-approval (T15), already
  answered. So self-quarantine moves from 400 to 403 and self-review from
  409 to 403.

This is a status change on `/v1/*`, which the promise above allows only as
an addition from v1.0; Cigua is not yet at v1.0, and the CHANGELOG marks it
as breaking. From v1.0 the status of a kind does not change, and a new
refusal takes an existing kind. The clients treat every 4xx but 408 and 429
as a refusal, so none of them changes.

## Amendment (2026-12-10): strict FIPS mode (B37)

`fips140=only` failed on two things: OSCAL identifiers were UUIDv5, which is
SHA-1, and SigV4 test fixtures had secrets so short that the first HMAC key
(`AWS4` and the secret) was under 112 bits.

- **OSCAL identifiers are version 4 UUIDs over SHA-256.** `oscal.UUID` takes
  the first 16 bytes of SHA-256 over Cigua's namespace and the name, and sets
  the version 4 and variant bits. The other options do not fit:
  - version 5 needs SHA-1;
  - version 8, where RFC 9562 puts SHA-256 name-based UUIDs, fails the
    OSCAL 1.1.3 schema, whose `UUIDDatatype` pattern allows only 4 and 5;
  - a random version 4 from `crypto/rand` passes the schema, but it ends
    reproducible reports: ADR-0021 relies on the same files giving the same
    report, and observations are ordered by UUID.

  The schema describes version 4 as "random or pseudorandom"; bits taken
  from SHA-256 are pseudorandom, and distinct names collide no more often
  than random version 4 UUIDs. A reader cannot tell these identifiers are
  name-based, and none needs to.
- **Fixture secrets have at least 10 characters**, like real ones (AWS
  issues 40). Production keys were already long enough: session, flow,
  reasoning, flow store and console keys are 32 bytes or more.
- **CI runs the suite in strict mode.** `make test-fips-only` runs
  `GODEBUG=fips140=only go test -short ./...` in the `contracts` job, next to
  `test-fips`. The full suite (without `-short`) also passed in strict mode
  on 2026-12-10.

Consequences:
- A report rebuilt from the same files by this release has other
  identifiers than one built by an earlier release. Nothing in Cigua
  compares identifiers across reports; an outside tool that keyed on them
  sees new subjects once.
- Residual: in strict mode an AWS secret access key under 10 characters
  makes the SigV4 signer panic instead of returning an error, and a
  dependency's code path that no test reaches (a Rego policy calling
  `crypto.md5`, for example) can still be refused.
- Closed on 2026-12-10 (B427): the SigV4 signer returns
  `ErrSecretTooShortForFIPS` instead of panicking. `AWSCredentials.CheckSecret`
  makes the check (strict mode only, `crypto/fips140.Enforced`), and the
  places that load AWS credentials at start call it: the S3 audit log, a
  Bedrock red-team target and the cloud-guardrails Bedrock backend. The
  guard gets its AWS credentials from the broker per request, so it blocks
  a request it cannot sign and names the reason. `credtest.FIPSOnly` runs a
  test again under `GODEBUG=fips140=only`, so `go test` covers strict mode
  without `make test-fips-only`. The other HMAC keys need no check: Cigua
  generates them or refuses them under 32 bytes at load.

## Amendment (2026-12-10): component versions in the matrix (B36)

The matrix covered Kubernetes only. The `compat` workflow gets a second job,
`components`, that runs `hack/e2e/components.sh COMPONENT VERSION` for each
component at N-1 and N:

| Component | N-1 | N | Check |
|---|---|---|---|
| Envoy Gateway | v1.9.5 | v1.10.0 | `gateway-inputs.sh`: the shipped gateway configs in front of the guard |
| Kyverno (chart) | 3.9.2 (v1.19.2) | 3.10.0 (v1.20.0) | `phase3-admission.sh`: the generated policy denies unsigned and unscanned images |
| Argo Workflows | v4.0.16 | v4.1.7 | the CronWorkflow and Workflow a RedTeamCampaign renders, dry-run against the release's CRDs |
| Istio | 1.31.5 | 1.32.1 | ambient mode; the chart in an ambient namespace; a pod there reaches the guard through ztunnel |
| OPA | v1.22.4 | v1.23.0 | the module built against it; the Rego bundle tests and the OPA adapter's importers |

- **Which versions.** N is the version the other suites already pin
  (`gateway-inputs.sh`, `phase3-admission.sh`, `go.mod`, the Argo release
  the CronWorkflow was validated on), so N moves with them. N-1 is the
  newest patch of the previous minor. Istio has no other suite, so N is its
  newest release. Every version was checked against the upstream release
  lists on 2026-12-10.
- **What the rows were before.** The B36 row said the cluster e2e pinned
  one version of each. Only Envoy Gateway and Kyverno were installed by a
  suite. Istio was in none, Argo's CRDs were used once by hand, and OPA is
  a library linked into the binaries, so its axis is a build against the
  other version, with no cluster.
- **Version-aware checks.** `gateway-inputs.sh` keeps its canary for Envoy
  Gateway issue #9726 a failure only on the pinned version; on another
  version it prints whether the issue is present. `phase3-admission.sh`
  takes `KYVERNO_COSIGN`, the cosign the chart's Kyverno vendors, for the
  B176 floor.
- **Cost.** Ten kind clusters, so the job runs weekly and on demand, not on
  pull requests.

Consequences:
- A version counts as supported once its job has passed; until then
  `docs/compatibility.md` lists N-1 as "in the matrix, not yet run".
- **Not run in this session** except the OPA rows (both passed locally).
  Docker did not respond, so the cluster rows were checked with actionlint
  and `bash -n` only.
- The Istio row is the one most likely to fail first. In ambient mode,
  traffic reaches a pod on the HBONE port 15008, and kubelet probes come
  from 169.254.7.127, so NetworkPolicies must allow both (Istio, "Ambient
  and Kubernetes NetworkPolicy"). The chart's policies allow neither: the
  guard takes only 9002, 8080 and 9090, and its readiness port 9002 only
  from the gateway's namespace.

## Amendment (2026-12-28): Envoy Gateway v1.10.1, OPA v1.23.3 in the matrix

| Component | N-1 | N |
|---|---|---|
| Envoy Gateway | v1.9.5 and v1.10.0 | v1.10.1 |
| OPA | v1.22.4 | v1.23.3 |

- v1.10.1 (2026-12-10) is the newest patch of the pinned minor and runs the
  same Envoy, 1.40.2. It is pinned in `gateway-inputs.sh` and `e2e.yml` but
  has not been run here, so v1.10.0, the last pin, stays in the N-1 column
  beside the previous minor until the suites have passed on v1.10.1.
- `go.mod` already linked OPA v1.23.3 (the newest release) while the matrix
  still named v1.23.0. `hack/compat-pins-test.sh` (in `make actions-test`)
  now fails when an N version differs from the pin it follows.

## Amendment (2026-12-30): the cluster rows have run (B36)

`components.sh` passed for every cluster row of the matrix, by hand on hosts
of 2 CPUs and 8 GB (Docker 29.1.3, kind v0.33.0, Kubernetes 1.37.0). Two
things in the checks, not in the chart, had to change:

- **Envoy Gateway.** With Docker's containerd image store, `kind load` refused
  the copy of the curl image: a bare `FROM` is the pulled multi-platform
  index. The copy now has a label, which makes it a single-platform image.
- **Istio.** istiod's default request of 500m CPU left no room for the chart
  on a node of 2 CPUs. The test cluster installs it with 100m: the row checks
  that the versions work together, not what they need.

The Istio NetworkPolicy failure that the 2026-12-10 amendment expected did
not happen: `networkPolicies.ambient` covers it. The matrix keeps v1.10.0
beside v1.9.5 until the maintainer drops it, and the `compat` workflow has
still to run these rows on a GitHub runner.
