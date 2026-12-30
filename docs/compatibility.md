# Compatibility, upgrades and FIPS

What Cigua promises from v1.0, how to upgrade, and how to build for FIPS
140-3. Production deployment profiles, qualification status, and operational
targets are in [production-support.md](production-support.md). Decision
record: [ADR-0038](adr/0038-api-versions-and-compatibility.md).

## Supported versions

| Component | Supported | Checked by |
|---|---|---|
| Kubernetes | the three newest minor versions (1.35, 1.36, 1.37 today) | `compat` workflow: `hack/e2e/upgrade.sh` on kind for each |
| Helm | 3.x | the same |
| Envoy Gateway | v1.10 (Envoy 1.40.2); the pin is v1.10.1. With `guard.identityHeader` set, Envoy 1.40.0 or later is required: older Envoy does not strip a client's own copy of a `claimToHeaders` header (Envoy 1.40.0 changelog, 2026-10-13). On v1.9.5, v1.10.0 and v1.10.1, ext_proc over mTLS works only while some route of the Gateway has a TLS backend (Envoy Gateway issue #9726, still there on 2026-12-30; `hack/e2e/gateway-inputs.sh` keeps a canary). BackendTrafficPolicy `requestBuffer.mode: LimitOnly`, which raises the request body buffer to the guard's limit without buffering requests in the gateway, is new in v1.10.0; v1.9 has no `mode` and buffers each request whole (B434). v1.9 is N-1. `components.sh` passed on v1.9.5, v1.10.0 and v1.10.1 on 2026-12-30 | cluster e2e (`phase8-helm.sh`); `compat` components job: `gateway-inputs.sh` on v1.9.5, v1.10.0 (the last pin) and v1.10.1 |
| Envoy (standalone) | `deploy/envoy/envoy-extproc.yaml` needs Envoy 1.36.0 or later: `request_body_buffer_limit`, which lets Envoy buffer the guard's 32 MiB request, is in the 1.36.0 API and not in 1.35.0 (B434), and 1.33.0 is the first release that sends `xds.virtual_host_name` to ext_proc (Envoy changelog, 2025-01-14; [ADR-0043](adr/0043-policy-inputs-from-the-gateway.md)); tested with 1.40.2 | `hack/e2e/gateway-inputs.sh`, run by hand (B242) |
| Kyverno | chart 3.10.0 (Kyverno v1.20.0, 2026-11-12), pinned in `phase3-admission.sh`. Floor: a Kyverno that vendors cosign v3.1.6 or later (GHSA-m887-h3mp-ww97, 2026-12-03). Not met yet: v1.20.0 vendors cosign v3.1.3, and there is no newer release as of 2026-12-07 (B176). Chart 3.9.2 (Kyverno v1.19.2, cosign v3.1.2) is N-1. `components.sh` passed on both charts on 2026-12-30; it checks the denials only, since admitting a signed modelcar needs `TLOG=1` and a Rekor entry | cluster e2e; `compat` components job: `phase3-admission.sh` on charts 3.9.2 and 3.10.0 |
| SPIRE | chart spire 0.31.1 (SPIRE 1.16.0, 2026-11-05) and spire-crds 0.6.1, pinned in `phase17-containment.sh`. SPIRE 1.16.0 vendors cosign v3.1.4, so do not configure a workload attestor `sigstore` block (B176) | cluster e2e |
| cert-manager and csi-driver-spiffe (plugin mTLS, the chart's default) | cert-manager v1.15.0 or later ([install](install.md#plugin-mtls)); run with cert-manager v1.22.0 and csi-driver-spiffe v0.16.0 on Kubernetes 1.36.1 (2026-12-28) | by hand: `PLUGIN_TLS=true hack/e2e/phase8-helm.sh` |
| Argo Workflows | v4.1 (one-shot campaigns ran on v4.1.7 on 2026-12-28, `hack/e2e/campaign-argo.sh`; the rendered CronWorkflow was validated on it on 2026-12-01). v4.0 is N-1. `components.sh` passed on v4.0.16 and v4.1.7 on 2026-12-30 | `compat` components job: the CronWorkflow and Workflow a RedTeamCampaign renders, dry-run against the CRDs of v4.0.16 and v4.1.7 |
| Istio (optional) | 1.31.5 and 1.32.1 in ambient mode: the chart with its NetworkPolicies and `networkPolicies.ambient`, and a waypoint that calls the guard through ext_proc with an `EnvoyFilter` ([runtime guard](runtime-guard.md#other-gateways-aaif)). `components.sh` passed on both on 2026-12-30, on a node of 2 CPUs with istiod asking for 100m CPU | `compat` components job: `components.sh istio` |
| OPA | linked into the binaries at the version in `go.mod` (v1.23.3); there is no OPA to install | CI at `go.mod`'s version; `compat` components job: the module builds, and the Rego bundle tests and the OPA adapter's importers pass, against v1.22.4 (N-1; passed on 2026-12-10) and v1.23.3 |
| Go (building from source) | the version in `go.mod` | CI |
| Python for the pickle scanner (model files) | Python 3.10 or later as `python3`: its syntax and `sys.stdlib_module_names`, which its ratings read, are 3.10's. The scan and `cigua doctor` refuse an older `python3` with the install hint and list the model files left unchecked. On 3.10.20 and 3.11.5 its tests pass except the six of `TwoNamesTest`, which need the Unicode Path field (0x7075) that `zipfile` reads from 3.12; before 3.12 `zipfile` reads the central-directory name, as PyTorch does, so those archives do not arise | the pickle scanner's tests in `ci.yml` run on the runner's Python only; 3.10 and 3.11 were run by hand on 2026-12-23; `TestAnOldPythonIsSaidPlainly` checks the refusal |
| Python SDK and Scan API client (`cigua-sdk`) | Python 3.10 or later (`requires-python`) | `python-sdk` job in `ci.yml`, on 3.10 and 3.15 |
| TypeScript Scan API client (`@cigua/scan-api`) | Node 18 or later (`engines`); Deno, Bun and browsers untested | `typescript-sdk` job in `ci.yml`, on Node 18 and 26 |

The `components` job of the `compat` workflow (weekly and on demand) runs
`hack/e2e/components.sh` for each component at N-1 and N. N is the version
the other suites pin; N-1 is the newest patch of the previous minor release.
A version counts as supported once its job has passed.

The cluster rows of 2026-12-30 ran `components.sh` by hand with the job's
versions, on hosts of 2 CPUs and 8 GB with Ubuntu 24.04, Docker 29.1.3 (the
containerd image store), kind v0.33.0, Helm 3.17.2 and Kubernetes 1.37.0.
The job itself has not run them on a GitHub runner, where the Docker and
Helm versions can differ.

## API stability

| Surface | Version | Promise |
|---|---|---|
| CRDs | `cigua.dev/v1beta1` (stored); `v1alpha1` served, deprecated | A served version is removed only after two minor releases with a deprecation warning, never in a patch release. Both versions have the same schema today. `v1` is planned with the same schema, minus `AgentPolicy.spec.profile`, which nothing reads and which is deprecated ([ADR-0066](adr/0066-v1-crds.md)) |
| Plugin contract | `cigua.plugin.v1` | Additive changes only; `buf breaking` against the base branch in CI (`make proto-breaking`). A breaking change becomes `v2`, and `v1` stays for two minor releases |
| Scan API | `/v1/*` | Additive changes only. A refusal answers the status of its kind: 400 invalid, 403 forbidden (acting on yourself included), 404 not found, 409 conflict, 410 expired (ADR-0038 amendment, B314) |
| CLI | flags and exit codes | A flag is renamed only with the old name kept, with a warning, for two minor releases |
| Findings (OCSF), SARIF, CycloneDX | pinned in `contracts/VERSIONS` | A standard version change is a minor release with a CHANGELOG note |

Deprecations are listed in the CHANGELOG under **Deprecated** and announced
one release before they take effect.

Deprecated now, removed in the next minor release: the ATLAS ids `AML.T0056`
(now `AML.T0085.003`) and `AML.T0057` (now `AML.T0085.002`) listed beside the
new ids in findings, and the OSCAL controls `atlas-t0056` and `atlas-t0057`.

Deprecated now, removed with `v1`: `AgentPolicy.spec.profile` (B307). The
guard never applied it: an agent's traffic is inspected with its route's
SecurityProfile or the default. A policy that sets it still loads; the
operator records a `DeprecatedField` Warning event on it, `cigua-guard`
logs a warning at start and on reload, and the CLI commands that load
AgentPolicies print one. Remove the field from your files
([ADR-0066](adr/0066-v1-crds.md) amendment).

## Upgrading

1. Read the CHANGELOG between your version and the target.
2. **Apply the CRDs first.** Helm installs `crds/` but never upgrades them:
   ```sh
   kubectl apply --server-side --force-conflicts -f deploy/helm/cigua/crds
   ```
   If you skip this step, `helm upgrade` stops before it changes anything and
   prints this command: the chart checks that the installed CRDs serve
   `v1beta1` (`hack/chart-crd-guard-test.sh` tests the check, `hack/e2e/upgrade.sh` on a cluster). New fields
   are additive, in both served versions. One example is RedTeamCampaign
   `status.recentRuns` (added 2026-12-07), the run history behind the
   console's risk-over-time chart. Under older CRDs the API server drops a new
   field, so the chart is empty but nothing fails.
   A new kind is the same: `ResponsePlaybook` (added 2026-12-10, Phase 18.6)
   is not served until its CRD is applied; until then the operator renders
   the other kinds into the guard config, logs that it does not watch
   ResponsePlaybooks, and starts watching them at the first reconcile after
   the CRD appears.
3. Upgrade the release:
   ```sh
   helm upgrade cigua deploy/helm/cigua -n cigua-system --reuse-values --wait
   ```

   **If you ran the old default of two guards** (a chart of this repository
   from before 2026-12-29), the default is now one:
   - With `--reuse-values`, as above, you keep two guards on the memory flow
     store, and the upgrade is refused before anything changes. Add one of
     `--set guard.replicas=1`; `--set guard.flowStore.backend=jetstream --set
     guard.flowStore.url=... --set guard.flowStore.hmacKeySecret=...` (the
     old `backend: memory` is carried over, so name the backend); or `--set
     guard.flowRouting=accept-split`.
   - Without `--reuse-values`, the release goes to **one guard**, with no
     PodDisruptionBudget. Set `guard.replicas` and the flow store to keep two
     ([install](install.md#on-kubernetes)).
4. To roll back, run `helm rollback cigua -n cigua-system`. The CRDs keep
   serving the earlier version, so the earlier release still works.

**The local guard needs an AgentPolicy.** `cigua guard --local` now exits with
status 2 when `--config` holds no `AgentPolicy`, because it would decide no
tool call. A script that uses it for content inspection only adds
`--allow-no-agent-policy`. The cluster guard is unchanged
([runtime guard](runtime-guard.md#before-there-is-an-agentpolicy)).

### From `v1alpha1` to `v1beta1`

Nothing breaks: `v1alpha1` is still served and the files you have still load.
`kubectl` prints a deprecation warning for `v1alpha1`. To finish the move,
before a release that removes `v1alpha1`:

```sh
# change apiVersion in your files and GitOps repos
sed -i 's|cigua.dev/v1alpha1|cigua.dev/v1beta1|' *.yaml
# rewrite stored objects at v1beta1, then forget v1alpha1 storage
for r in $(kubectl get crd -o name | grep 'cigua.dev$'); do
  kubectl get "${r#*/}" -A -o json | kubectl replace -f -
  kubectl patch "$r" --subresource=status --type=merge -p '{"status":{"storedVersions":["v1beta1"]}}'
done
```

`hack/e2e/upgrade.sh` runs exactly these steps.

## FIPS 140-3

Build the binaries against the Go Cryptographic Module v1.0.0 (CMVP
certified):

```sh
make build-fips          # bin/fips/{cigua,cigua-guard,cigua-operator,cigua-worker,cigua-broker}
make test-fips           # the test suite with GODEBUG=fips140=on
make test-fips-only      # the test suite with GODEBUG=fips140=only (strict)
go version -m bin/fips/cigua-guard | grep GOFIPS140
```

A binary built this way runs with `fips140=on`: the standard library uses
only the validated module for cryptography (TLS, signatures, SigV4 HMAC,
hashes).

**Strict mode.** Run with `GODEBUG=fips140=only` to make a non-approved
algorithm fail instead of run: SHA-1, MD5, or an HMAC key under 112 bits.
Cigua's own code uses none of them. OSCAL identifiers come from SHA-256
(version 4 UUIDs, reproducible from the same input; ADR-0038 amendment), and
the HMAC keys Cigua generates or loads are 32 bytes or longer (session keys,
flow state and reasoning binding keys, flow store keys, the console's key).
CI runs the suite in this mode (`make test-fips-only`).

An AWS secret access key under 10 characters cannot sign in strict mode,
because SigV4's first HMAC key is `AWS4` and the secret. AWS issues
40-character secrets, but S3-compatible stores such as MinIO accept 8. Such
a secret is refused with an error that names FIPS 140-only mode: at start
for the S3 audit log (`-audit-log s3://...`), a Bedrock red-team target and
the cloud-guardrails plugin's Bedrock backend, and per request in the guard,
which blocks a request whose minted AWS credentials it cannot sign (B427).
Outside strict mode a short secret still signs.

One limit: a dependency's code path that no test reaches can still be
refused, for example a Rego policy that calls `crypto.md5` or `crypto.sha1`.

Not supported:
- **Plugin images.** The Python detector plugins use their own crypto
  libraries. Run them on a FIPS-enabled base image if your policy covers
  plugins.
- **Certification of Cigua itself.** Cigua uses a validated module; Cigua
  itself is not validated.
