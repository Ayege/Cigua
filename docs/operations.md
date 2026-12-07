# Operating Cigua in production

This guide covers sizing, high availability, SLOs, runbooks, key rotation,
backups and air-gapped installs. Open production gaps are tracked in the
[backlog](backlog.md).

## High availability

| Component | Default | Notes |
|---|---|---|
| `cigua-guard` | 2 replicas, `guard.state: kubernetes`, PodDisruptionBudget `maxUnavailable: 1`, topology spread across nodes | Approvals, runtime grants, grant counters and runtime quarantines are shared by every replica ([ADR-0027](adr/0027-shared-guard-state.md)). The chart refuses `state: memory` with more than one replica. Optional CPU autoscaling: `guard.autoscaling.enabled=true` (needs metrics-server). NetworkPolicy: ext_proc (9002) in only from `guard.networkPolicy.extprocFrom`, default the `envoy-gateway-system` namespace, and the chart fails when it is empty; the Scan API (8080) is open to the cluster unless `guard.networkPolicy.scanAPIFrom` narrows it (the console is always admitted); metrics (9090) open ([ADR-0042](adr/0042-authenticated-guard-edge.md) amendment). Egress: DNS, the API server (`state: kubernetes`), the plugin pods, the store and broker when enabled, and `guard.networkPolicy.egressTo` (default `knative-eventing`) ([ADR-0046](adr/0046-plugin-output-is-untrusted.md)). ext_proc is plaintext and trusts no peer until `guard.extprocTLS` is on (mTLS with the gateway's SPIFFE id, [ADR-0042](adr/0042-authenticated-guard-edge.md), [install](install.md#guard-edge-mtls)): until then no request has an identity, so tool calls under an AgentPolicy are blocked |
| Detectors (`cigua-coraza`, ML plugins) | PodDisruptionBudget, no egress (NetworkPolicy), ingress from the guard and the Bench job; mTLS with their own X.509-SVID (`plugins.tls`) | A detector that is down triggers the route's failure mode: tool calls fail closed, chat follows the profile |
| `cigua-worker` | 1 replica; NetworkPolicy: CloudEvents in on 8080 from the namespace and `worker.allowFrom` (Knative broker); egress to DNS, HTTPS, the namespace and `worker.egressTo` | Processes scan events and syncs the registry name lists (CG-CODE-004). It never needs the guard, the store or the console |
| `cigua-store` alerts | Rules in `store.alerts` (ConfigMap), channel secrets in `store.alerts.secret`; with rules set, egress to DNS, HTTPS and `store.alerts.egressTo` | Evaluated every `store.alerts.interval`. A channel that fails is logged and retried at the next evaluation; cooldowns reset on restart, so the last alert may repeat once (ADR-0030) |
| `cigua-operator` | 1 replica with leader election | Renders guard config from CRDs. The guard keeps the last good config if a render fails |
| `cigua-console` | Off by default; 1 replica, read-only RBAC | Must sit behind the gateway's OIDC ([console](console.md)) |
| Envoy `ext_proc` | `failure_mode_allow: false` | If every guard is down, Envoy refuses traffic (fail closed) |

**Token budgets** (`GatewayPolicy.spec.tokensPerMinute`) are enforced per
guard replica. For a fleet-wide ceiling, also set Envoy Gateway global rate
limiting on the route (a `BackendTrafficPolicy` with `rateLimit.global`). Or
divide the budget by the replica count.

## SLOs and alerts

| SLO | Target | Signal |
|---|---|---|
| Guard availability | 99.9% of requests get a verdict | `cigua_verdicts_total` rate vs. Envoy `ext_proc` errors |
| Added latency (guard + detectors), chat | p95 ≤ 150 ms on CPU with Coraza only; per-detector p95 ≤ 50 ms with GPU/KServe ML | `cigua_inspection_seconds` histogram |
| Detector health | < 0.1% failed or timed-out calls per detector | `cigua_detector_failures_total` |
| Kill switch | An agent is blocked at every replica within 5 s | `hack/e2e/state-shared.sh` |
| Coverage | No critical id `not-covered` on any route | `cigua coverage`, `CG-POS-020/021` PolicyReports |

The shipped `PrometheusRule` alerts on block-rate spikes
(`CiguaBlockedRateHigh`), detector failures (`CiguaDetectorFailures`) and
goal-hijack detections (`CiguaGoalHijackDetected`). Measure your own baseline with the load
generator:

```sh
go run ./hack/load -url http://<guard-or-envoy>/v1/chat/completions -c 32 -d 60s -size 2000
go run ./hack/load -url http://<guard>:8080/v1/scan -scan -token "$CIGUA_API_KEY" -c 16 -d 60s
```

### Load baseline

Measured on 2026-12-02 with `hack/load`, on one laptop (Apple M2 Pro, 10
cores). The guard is `cigua guard --local` with `examples/guard/config`, in
front of the mock LLM; the detectors run on the same machine. These numbers
are a baseline, not a capacity guarantee. Re-run on your own nodes.

| Setup | Message | Clients | Throughput | p50 | p95 | p99 |
|---|---|---|---|---|---|---|
| Mock LLM directly (no guard), reference | 200 B | 16 | 63,267 req/s | 0.2 ms | 0.6 ms | 0.9 ms |
| Guard + Coraza/CRS | 200 B | 16 | 1,657 req/s | 8.5 ms | 17.0 ms | 25.2 ms |
| Guard + Coraza/CRS | 16 KB | 16 | 39.5 req/s | 384 ms | 569 ms | 644 ms |
| Guard + Coraza/CRS + ML detectors (CPU) | 200 B | 4 | 9.1 req/s | 440 ms | 595 ms | 724 ms |

What this means:
- **Small chat messages:** with Coraza alone, the guard adds about 17 ms at
  p95 at 1,600+ req/s on one process. That is well within the SLO.
- **Large bodies are expensive with Coraza** (16 KB: about 0.5 s at p95 with
  16 concurrent clients). Set per-direction size limits, scale Coraza
  horizontally, and keep large-document traffic on routes with lighter
  profiles.
- **ML detectors on CPU are the bottleneck** (about 9 req/s). Serve them on
  GPU or with quantized models through KServe (ADR-0013) for production
  throughput. Per-detector p95 ≤ 50 ms needs GPU.
- In the ML run, 99 of 183 responses were blocks. That was the example
  profile's finance-topic guardrail matching the filler text, not
  infrastructure errors. The generator now uses neutral text.

## Runbooks

### Guard pods are down or crash-looping
1. `kubectl -n cigua-system describe deploy cigua-guard` and the pod logs.
   Look for a config render error, a missing Secret, or the shared-state
   cache not syncing (RBAC).
2. While no guard answers, Envoy refuses traffic (fail closed). That is
   intended.
3. Shared state: `kubectl auth can-i list toolapprovals.cigua.dev
   --as=system:serviceaccount:cigua-system:cigua-guard -n cigua-system`.

### A detector is degraded
1. `cigua_detector_failures_total` rises, and verdicts carry
   `failed_detectors`.
2. Tool calls fail closed. Chat follows the profile (`failureModes`).
3. Roll back to the last good plugin image (digest-pinned). Its scorecard
   still holds because Bench gates upgrades.
4. A plugin degrades after five failures of one cause (timeout, unreachable,
   invalid reply, other error) since its last success. These are not
   counted, so padded requests cannot degrade it for everyone (B181):
   - timeouts on content past its input budget: the `max_input_bytes` it
     declares in `Describe`, which `maxInputBytes` in the plugins file or
     CiguaPlugin overrides; default 64 KiB, the guard's window (B226);
   - refusals of the input (gRPC `InvalidArgument`, `ResourceExhausted`,
     `OutOfRange`);
   - replies that report content as not inspected (`uninspected`,
     ADR-0046).

   Set `maxInputBytes` to the size the plugin answers within the detector
   deadline (measure it with `cigua bench`). Those calls still fail, and
   the failure mode applies to them.
5. Verdicts list coverage gaps: "detector X did not check ..." or "did not
   inspect bytes ...; the failure mode applies". The plugin answered but
   skipped an id (a cloud backend down) or part of the content (over its
   size limit). That is not a degraded plugin; look at the plugin's own
   logs for the backend or the limit.

### The guard cannot reach a plugin over mTLS
1. The plugin's calls fail (`cigua_detector_failures_total`) and the error
   names the TLS problem. "peer (SPIFFE id ...) is not [...]": the plugin's
   certificate is not the pinned identity. Check `operator.trustDomain`
   against csi-driver-spiffe's `app.trustDomain`, and the plugin's service
   account.
2. "plaintext to X refused": the plugins file names an endpoint that is
   not loopback or a Unix socket without `tls: true`, and the guard does
   not start. Set `tls` and `identity`, or `plaintext: true` for
   development.
3. A handshake failure without a pinning error: the plugin refused the
   caller's certificate. Check that its `CIGUA_TLS_CLIENTS` lists the caller
   (the chart sets the guard, and the Bench job for detectors). A Python
   plugin answers PERMISSION_DENIED "client identity is not in
   CIGUA_TLS_CLIENTS".
4. Pods stuck in `ContainerCreating` with a `spiffe.csi.cert-manager.io`
   mount error: csi-driver-spiffe is not installed or has no issuer, or the
   service account lacks the `cigua-svid` Role (the chart grants it).
5. To run without certificates in development, set `plugins.tls=false`.

### Stop an agent now (kill switch)
```sh
cigua agent quarantine --api https://cigua-guard:8080 --agent spiffe://… --reason "…"
# or: kubectl apply an AgentQuarantine (same effect, every replica)
cigua agent release --api https://cigua-guard:8080 --agent spiffe://…   # or delete the AgentQuarantine
```
Both are audited. An agent identity can't quarantine or release itself.
With `guard.state: kubernetes`, one `--api` is enough: every replica shares
the quarantine. With memory state, repeat `--api` for every replica.

### A policy bundle is refused
Custom Rego rules load only from a signed directory
([ADR-0045](adr/0045-signed-policy-bundles.md)). When a new bundle is
refused, the bundle in effect keeps deciding, so nothing fails open, but the
change you shipped is not running.
1. Find the reason: `kubectl -n cigua-system get events --field-selector
   reason=PolicyBundleRefused` (operator), the guard's `/readyz` details
   (`policy.last_rejected`), its log line `policy reload rejected; keeping
   the policy bundles in effect`, and `cigua_policy_bundle_rejected_total`
   by `reason`:
   - `unsigned`: no `bundle.dsse`, or no trusted key configured.
   - `signature`: no trusted key signed it.
   - `contents`: a file is missing, extra or changed since it was signed.
   - `rollback`: signed before the bundle in effect.
   - `read`: the directory could not be read.
2. Reproduce it where the bundle was built: `cigua policy verify DIR --key
   policy.pub` prints the same reason and compiles the rules.
3. Fix the cause, then sign the directory again (`cigua policy sign DIR
   --key policy.key`) and update the ConfigMap. Never set
   `guard.policyBundle.allowUnsigned` to get past a refusal: it is a
   coverage gap (CG-POS-027) and turns off the check for every later
   change too.

A refused older bundle is not a fault: someone (or something) put back a
bundle signed before the one in effect. The guard keeps the newest
signed_at it has seen in memory and the operator compares with the bundle it
rendered, but a guard that restarts with only an old directory on disk
accepts it. To make sure an old signed bundle never loads again, rotate the
key (see key rotation).

### Approvals pile up
`cigua ui` or `cigua approvals list` shows pending approvals. The guards
delete expired approvals, expired runtime grants and their counters every 10
minutes (one hour of grace). Policy-grant counters are kept.

## Key rotation

| Secret | How to rotate without downtime |
|---|---|
| Scan API keys (`guard.apiKeysSecret`, key `keys`) | Keys are a comma-separated list. Add the new key, roll the guard, move clients, remove the old key, roll again |
| Approver keys (`guard.approverKeysSecret`) | Same procedure. Approver keys can decide approvals, so rotate them on any staff change |
| Console approver key (`console.approverKeySecret`) | Add a new approver key on the guard first, then update the console Secret, then remove the old one |
| Console query key (`console.queryKeySecret`) | Add a new key to `store.queryKeysSecret`, update the console Secret, roll the console, remove the old key |
| Console API tokens (`console.apiTokensSecret`, key `tokens`) | Tokens are a comma-separated list. Add the new token, roll the console, move the Backstage proxy, remove the old one |
| Broker credentials and SPIFFE SVIDs | SVIDs rotate automatically (SPIRE). Upstream credentials minted by the broker are short-lived (≤ 15 min) |
| Plugin mTLS certificates (`plugins.svid`) | csi-driver-spiffe renews each pod's X.509-SVID; the guard, the Go plugins and the Python SDK read the files again for each new connection, so nothing restarts. A cert-manager Certificate Secret (`plugins.overrides`) is renewed by cert-manager and picked up the same way |
| Signing (models, releases) | Keyless Sigstore. Identities, not keys, are pinned in policy. A ScanPolicy keyless `subject` is matched exactly; `subjectRegExp`, for several workflows or branches, must match the whole certificate subject (escape dots) |
| Policy bundle key (`guard.policyBundle.publicKey`, `--policy-key`) | The value may hold several PEM keys ([ADR-0045](adr/0045-signed-policy-bundles.md)). 1. `cigua keygen --out policy-2`, then append `policy-2.pub` to `publicKey` and `helm upgrade` (the operator and the guard roll and now trust both keys). 2. Sign with `policy-2.key` in CI (`cigua policy sign`) and update the ConfigMap. 3. When `kubectl get events --field-selector reason=PolicyBundleRendered` shows the new bundle, remove the old key from `publicKey` and upgrade again. Every bundle signed with the old key is refused from then on, including replays. Rotate on any suspected key exposure, and when an old signed bundle must never load again (see below) |

## Backups

- **CRDs and resources:** back up the `cigua.dev` resources with your
  cluster backup tool (for example Velero, CNCF):
  - configuration: profiles, policies, campaigns, assets;
  - state: approvals, grants, quarantines.
- **Audit log:** `--audit-log` writes a hash-chained log with signed
  checkpoints (Phase 20). Ship it to WORM storage, and verify it with
  `cigua compliance verify`.
- **Threat-intel cache and scorecards:** these can be rebuilt with
  `cigua intel sync` and Bench. No backup is needed.

## Upgrades

Apply the CRDs before `helm upgrade` (Helm never upgrades `crds/`). Steps,
rollback and the `v1alpha1` → `v1beta1` storage migration are in
[compatibility](compatibility.md#upgrading).

## Air-gapped installs

- Images are digest-pinned and signed. Mirror them, then set
  `image.requireDigest=true`.
- **ML detectors start offline** when their models are cached. Bake the
  models into the image, or pre-populate the Hugging Face cache volume. Set
  `CIGUA_ML_ALLOW_DOWNLOAD=1` only to refresh them. Any network call is
  time-bounded, so a missing route can't hang startup.
- Threat intel: run `cigua intel sync` where there is network, then copy the
  cache directory (`CIGUA_INTEL_DIR`).
