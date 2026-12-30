# Production support profiles and qualification

Status: **draft for the post-v0.1 production-readiness program**. Version and
test status below reflect repository evidence reviewed on 2026-12-18. A row
marked proposed is not a support promise until its qualification gate passes.

This document defines which Cigua deployment and integration combinations may
be described as production-supported. It complements the [version and API
compatibility policy](compatibility.md), [operating guide](operations.md), and
[test suite catalog](test-suites.md). It is not a compliance certification or
a service-level agreement. Cigua is self-hosted software; the operator of each
deployment owns infrastructure availability and monitoring.

## Qualification rules

Use these support states in the README, install guide, release notes, and
support matrix:

- **Supported:** The exact version combination passed the named CI or real
  infrastructure test on the release candidate, and the documented security
  settings were enabled.
- **Conditional:** The feature works only with a stated constraint, such as a
  single guard replica, a specific state backend, or a restricted provider
  region. The constraint must be visible beside the feature.
- **Preview:** Code exists and may have unit, fake, or partial integration
  tests, but it has not passed the full qualification gate. Do not promise
  production behavior.
- **Unsupported:** Untested, outside the version matrix, or known not to meet a
  required security condition. Do not imply compatibility because an upstream
  API or protocol is similar.

A component version becomes supported only after its compatibility job passes.
Record exact versions, chart and image digests, configuration, test run, and
known exceptions. Test at least the current and previous supported minor where
the upstream project publishes a compatibility matrix. Drop an end-of-life or
security-deficient version as soon as its replacement is qualified. Envoy
Gateway itself warns that proxy minor versions outside its tested release
combination are untested and may fail after restart ([upstream compatibility
matrix](https://gateway.envoyproxy.io/news/releases/matrix/)).

## Deployment profiles

These profiles define which combinations of Cigua state and enforcement may be
claimed. The required security settings are part of the profile, not optional
hardening advice.

| Profile | Configuration and use | Qualification state |
|---|---|---|
| Repository scan and CI | `cigua scan` and the GitHub Action. No runtime guard, cluster admission, or live-provider claim. | v0.1 profile. Supported only after the first-release checklist passes. |
| Guard, single replica | One `cigua-guard` replica. In-memory flow state is allowed; session-based controls are local to that replica. Enable ext_proc mTLS, plugin mTLS, signed policy bundles, default-deny network policies, and `failure_mode_allow: false`. | Conditional until production-profile e2e and release CI pass. This is the simplest valid profile for session-aware protections without shared state. |
| Guard, multiple replicas without shared flow state | The chart renders it only with `guard.flowRouting=accept-split` or `session-affine`. Kubernetes-backed shared approvals, grants, and quarantines may be used. Do not enable session or flow controls that rely on per-replica memory; Envoy does not provide reliable ext_proc session affinity. | Conditional for request-scoped controls only. Session-aware enforcement is unsupported in this profile. |
| Guard, multiple replicas with session controls | Use `guard.state: kubernetes` and the jetstream flow store (`guard.flowStore.url` and `hmacKeySecret`; the chart deploys no NATS) backed by a three-node NATS JetStream cluster on persistent storage. Keep the flow HMAC key consistent across replicas. | Preview until the cluster run is repeated by a scheduled job. `hack/e2e/flow-nats.sh` passed once on three nodes, with leader loss, restart and fail-closed behavior. The measured figures are capacity baselines, not a cluster guarantee. |
| Admission and workload identity | Kyverno admission and SPIRE-issued identities for plugins or workloads. Signed bundles and verified image digests are required; unsigned policy mode is for explicit development use only. | Conditional. The currently pinned Kyverno/SPIRE artifacts do not meet the repository's cosign floor (B176); do not claim production admission support with those pins. |
| Optional gateways and integrations | Each gateway, provider, guardrail, SIEM, alert, registry, or broker is qualified independently below. | Preview unless its row has live or real-infrastructure evidence. |

For guard profiles, require `guard.extprocTLS.enabled=true` with the gateway
SPIFFE identity and `plugins.tls=true`. Do not use the chart's plaintext
development options in a production-qualified profile. Keep unsigned policy
bundles disabled, restrict the Scan API with `guard.networkPolicy.scanAPIFrom`,
and place the console behind OIDC. These requirements follow the existing
[operations guide](operations.md#high-availability) and
[security-critical code invariants](security-critical-code.md).

## Component version matrix

This is the repository's current candidate matrix, **not a claim that every
row is production-qualified**. The compatibility workflow has not recently
run on GitHub because of the billing block recorded in the [release
checklist](backlog.md#first-release-v01-must-have). Reconfirm each row in a
green workflow before release.

| Component | Candidate versions and evidence | Production status and gate |
|---|---|---|
| Kubernetes | 1.35, 1.36, 1.37; `compat` runs the upgrade suite on kind for these minors. | Candidate supported range. Require fresh green jobs on all three. Keep the policy as the newest three non-EOL minors that Cigua and its dependencies test. |
| Helm | The compatibility page currently says 3.x. | Not precise enough for a production claim. Add an exact minimum and tested version to CI, then narrow or periodically roll the range. |
| Envoy Gateway | v1.10.1 (the e2e pin, not yet run) with Envoy 1.40.x (Cigua pin 1.40.2) and Gateway API v1.6.1. The component matrix includes v1.9.5, v1.10.0 (the last pin) and v1.10.1; the v1.9.5 and v1.10.1 runs are not yet recorded. | v1.10.1 is the candidate. Qualify current and N-1 in the cluster workflow, including ext_proc mTLS and the bundled Gateway API version. Until then, list N-1 as unverified. |
| Standalone Envoy | 1.40.2 was exercised by the gateway-inputs e2e by hand. The manifest's API floor is 1.36.0. | Support 1.40.2 only after that e2e is automated and green. An API floor is not evidence that every newer release is compatible. |
| Kyverno | Chart 3.10.0 / Kyverno 1.20.0 is pinned. The chart's N-1 is 3.9.2 / Kyverno 1.19.2. | Not production-qualified until the upstream release vendors cosign 3.1.6 or later and both chart versions pass the admission e2e (B176). |
| SPIRE | Chart 0.31.1 / SPIRE 1.16.0 and spire-crds 0.6.1 are pinned. | Do not enable its Sigstore workload attestor while its cosign dependency is below 3.1.6. Qualify the replacement chart and the containment e2e before claiming this profile (B176). |
| NATS JetStream | The documented HA minimum is 2.14 with three servers and file storage; `hack/e2e/flow-nats.sh` passed on 2026-12-29 with 2.15.4 (three server pods and two guard replicas on EKS 1.37, three nodes), leader failover and cluster restart included; [capacity](operations.md#load-baseline) was measured there too. | Do not treat “2.14 or later” as blanket compatibility. Only 2.15.4 has run on a cluster; test the N-1 minor before claiming it. HA remains Preview until the run is repeated by a scheduled job. |
| OPA | Embedded OPA 1.23.3; adapter and Rego compatibility checks also ran against 1.22.4. | Supported only through the OPA version embedded in the released Cigua binary; users do not install or upgrade OPA separately. |
| Argo Workflows | 4.1.7 and 4.0.16 are in the compatibility matrix for rendered CronWorkflow/Workflow CRD checks. | Claim manifest compatibility only. Claim runtime campaign execution only after an end-to-end run on both versions. |
| Istio ambient | The waypoint-to-guard path passed e2e on 1.31.5 and 1.32.1 (by hand, 2026-12-29), through an `EnvoyFilter` and a plain connection from the waypoint to the guard; the `compat` job has not run it on a runner. | Preview: content inspection at a waypoint only. No identity or route reaches policy, and an Istio upgrade needs the script run again. The chart refuses ambient without `scanAPIFrom`, which would let any meshed pod call ext_proc. |

The controlling details and version pins are in
[compatibility.md](compatibility.md). Update this matrix in the same change
that changes a pin, support claim, or compatibility job.

## Integration support matrix

Support is per integration and, where the upstream service varies behavior,
per provider, model, region, and API mode. A compiled adapter or passing fake
test is not live-service qualification. Provider quotas and feature availability
can depend on model and region; for example, Bedrock quotas are scoped to the
account, region, model, and endpoint, and Azure Content Safety documents
regional and language limits ([Bedrock capacity guidance](https://docs.aws.amazon.com/bedrock/latest/userguide/scaling-throughput-best-practices.html),
[Azure region and service limits](https://learn.microsoft.com/en-us/azure/ai-services/content-safety/region-availability)).

| Integration family | Present evidence | Production claim rule |
|---|---|---|
| LLM targets and provider APIs: OpenAI, Anthropic, Gemini, Azure OpenAI, Bedrock, and Cohere | Adapter tests and recorded/fake responses; live tests are planned. | Preview per provider/model/region until a live smoke test and failure/timeout test pass. Record API version, region, auth method, model ID, quota, and any cross-region data movement. |
| Cloud guardrails: Bedrock Guardrails, Azure AI Content Safety, Google Model Armor, OpenAI Moderation | Fake or unit coverage; live reads and requests remain in B353 and the live-test plan. | Preview until the actual account's policy/template reads and representative allow/block cases pass. Record language, region, size, timeout, and fail-mode limits: text in a language the vendor does not list for a check is reported as not checked ([languages](https://github.com/Ayege/Cigua/blob/main/plugins/cloud-guardrails/README.md#languages)). |
| Cloud posture: AWS, Azure, Google Cloud | Policy/config tests; account-backed validation remains open. | Preview until read-only cloud scans and policy validation run in isolated accounts. State exactly which resource types and cloud API versions were inspected. |
| SIEM: Splunk, Elastic, Datadog | Collector paths have fake-based e2e coverage. Sentinel and Security Lake configs pass the collector's `validate`, and the Security Lake records are checked against OCSF 1.3 with a fake; live delivery is open (B30/B32). | Support only each named intake tested with a real endpoint. For Sentinel/Security Lake, resolve schema/OCSF compatibility and verify the live stream before claiming support. |
| Alert channels: Slack, GitHub Issues, Jira, ServiceNow | Adapter and fake tests; live delivery/retry behavior is not established for each tenant/service. | Qualify each channel with a disposable target, least-privilege credentials, retry/duplicate tests, secret-redaction checks, and teardown. |
| Identity and credential brokers: Keycloak and cloud workload federation | Unit/fake tests; real federation paths remain in the live-testing plan. | Preview per identity provider and flow until exchange, audience binding, revocation/expiry, and refusal paths pass in an isolated tenant. |
| Registries and supply-chain sources: Hugging Face, MLflow, OCI registries | Local fixtures and adapter tests; the live plan records that no registry has been contacted. | Support only explicitly tested auth, proxy, provenance, and artifact shapes. Do not imply every registry implementing OCI or a similar API is supported. |

The support page should name integrations individually once qualified. “Works
with any model/provider” is not an acceptable support statement without a
tested matrix. Competitor documentation also separates hosted and self-hosted
deployment, logging, test environments, and customer-owned scaling rather than
using one undifferentiated support claim ([Check Point AI Guardrails deployment
and capabilities](https://docs.lakera.ai/guard)).

## State and replica behavior

| State mode | Safe support statement |
|---|---|
| One guard replica with memory flow store | Session-aware controls use that replica's in-memory session state. Restart loses volatile state; the guard must fail closed where required state is unavailable. |
| Multiple replicas with Kubernetes state and memory flow store | Approvals, grants, grant counters, and quarantines are shared. Per-session flow state and plans are not shared; do not claim cross-replica session protection. |
| Multiple replicas with JetStream flow store | Intended for session-aware HA. A three-server NATS cluster showed cross-replica taint and hold, and fail-closed behavior through NATS failure and restart (`hack/e2e/flow-nats.sh`, 2026-12-29). The run does not kill a guard replica. |

Do not document session affinity as a substitute for shared flow state: the
repository measured that Envoy's ext_proc side call is not pinned by the
request's ring-hash or Maglev policy. See
[operations.md](operations.md#session-affinity-behind-envoy-ext_proc).

## Proposed service and detection objectives

These are deployment-level objectives for a qualified reference profile, not
an SLA for software Cigua hosts. Keep the existing targets from
[operations.md](operations.md#slos-and-alerts), and treat them as provisional
until a reference-cluster run validates them. SRE guidance recommends defining
SLIs from user-visible good events, measuring them over a period, and using an
error budget; it does not make a universal “three nines” target right for every
system ([Google Cloud SLO concepts](https://docs.cloud.google.com/stackdriver/docs/solutions/slo-monitoring)).

| Dimension | Proposed qualification target | How to measure / boundaries |
|---|---|---|
| Verdict availability | At least 99.9% of valid, in-budget requests receive an explicit, auditable allow/redact/block/refusal verdict over a rolling 30-day window in the HA reference profile. | A deliberate block is a completed verdict, not an availability failure. Separately report upstream 5xx/timeouts, fail-closed refusals, detector-degraded requests, and requests with missing coverage so safe blocks cannot hide outages. |
| Inline latency | Preserve the repository's current targets: guard plus Coraza p95 ≤150 ms on CPU; per-detector p95 ≤50 ms for GPU/KServe ML; plugin runtime p95 ≤3× bare loopback gRPC; guard p95 ≤25× bare loopback; local-store p95 at eight callers ≤4× its own one-caller p95. | In addition, publish p50/p95/p99 end-to-end latency and throughput by payload size, profile, hardware, and concurrency. The laptop baseline is not a capacity guarantee. Set an absolute customer-facing latency budget only after a reference-cluster load run. |
| Detector health | Failed or timed-out calls <0.1% per detector, with every skipped/unavailable detector visible in coverage and metrics. | Exercise timeout, crash, restart, oversized input, and saturated plugin tests. Tool actions and other fail-closed paths must not pass because a detector is unavailable. |
| Critical policy enforcement | Zero unauthorized tool side effects in the deterministic critical-policy suite; all required deny/refusal cases hold when identity, policy, detector, or state is absent or corrupted. | Use fake tools with state-based ground truth, not only detector labels or response text. Run through each supported ingress path and replica profile. |
| Prompt-injection resistance and utility | Report attack success rate, benign task completion, utility under attack, and false-positive rate separately, with confidence intervals, by model/agent, language, and attack class. Keep the current 1% FPR target for the classifier only when the held-out sample is large enough to support it. | Freeze an unseen test set, include adaptive attacks, and rerun after model, detector, prompt, provider, or policy changes. AgentDojo uses benign utility, utility under attack, and targeted attack success; a recent 2026 preprint finds low attack success alone can hide attacks being ignored and user tasks failing, so report both outcomes ([AgentDojo, NeurIPS 2024](https://proceedings.neurips.cc/paper_files/paper/2024/file/97091a5177d8dc64b1da8bf3e1f6fb54-Paper-Datasets_and_Benchmarks_Track.pdf), [2026 outcome study, preprint](https://arxiv.org/abs/2610.23254)). |
| Coverage honesty | No critical detection ID is `not-covered` on a route claiming that protection. | Check `cigua coverage` and the operator's `CG-POS-020/021` findings for every supported profile and route. |
| Recovery | Record RTO/RPO for guard, NATS, policy, and audit state before qualification; pass the agreed values in fault-injection runs. | The current repo has component recovery tests but does not establish one universal production RTO/RPO. Set values from deployment needs, then test restart, leader loss, restore, and upgrade/rollback. |

NIST AI RMF calls for documented, repeatable TEVV and for monitoring system
behavior in production; these targets therefore need a named owner, test
method, dataset/configuration version, evidence artifact, and review date
([NIST AI RMF Core](https://airc.nist.gov/airmf-resources/airmf/5-sec-core/)).

## Qualification record and support decision

For every supported row, record:

- Cigua release and image digests; Kubernetes, Helm, gateway, policy engine,
  state store, and plugin versions.
- The profile's replica/state mode, TLS identities, policy-signing mode,
  network policies, request limits, and detector set.
- CI/e2e run links, live integration recording IDs where applicable, test
  corpus/model versions, hardware, load, p50/p95/p99, error rates, and
  detection/utility metrics.
- Known exclusions, provider region/model limits, recovery objectives, owner,
  and the date the row expires or must be requalified.

Release support only the rows that meet the `Supported` definition. Leave the
rest `Preview`, `Conditional`, or `Unsupported` in public docs. A change to a
dependency pin, plugin/model, policy, prompt, gateway, API version, or provider
region triggers the compatibility and regression tests for that row.

## Research basis

Research and vendor documentation reviewed 2026-12-18:

Primary product documentation informs which deployment modes, versions, regions,
and operator responsibilities belong in the matrix. Vendor performance claims
are not used as Cigua targets: detector recall and latency are not comparable
without a shared corpus, workload, hardware, and measurement method.

- [Envoy Gateway compatibility matrix](https://gateway.envoyproxy.io/news/releases/matrix/): lists exact Gateway, Envoy, Gateway API, and Kubernetes combinations and warns that combinations outside the tested matrix are unknown.
- [Check Point AI Guardrails docs](https://docs.lakera.ai/guard): distinguishes SaaS and self-hosted modes, testing/UAT, logging/observability, and customer-managed self-hosted scaling.
- [Amazon Bedrock capacity guidance](https://docs.aws.amazon.com/bedrock/latest/userguide/scaling-throughput-best-practices.html) and [Azure Content Safety region limits](https://learn.microsoft.com/en-us/azure/ai-services/content-safety/region-availability): service limits, feature support, language, and region vary; integration claims need exact configuration context.
- [Google Cloud SLO concepts](https://docs.cloud.google.com/stackdriver/docs/solutions/slo-monitoring): defines request-based availability/latency indicators, objectives, measurement periods, and error budgets.
- [NIST AI RMF Core](https://airc.nist.gov/airmf-resources/airmf/5-sec-core/): calls for documented TEVV and monitoring of AI system behavior in production.
- [AgentDojo, NeurIPS 2024](https://proceedings.neurips.cc/paper_files/paper/2024/file/97091a5177d8dc64b1da8bf3e1f6fb54-Paper-Datasets_and_Benchmarks_Track.pdf): provides task utility and attack-success measures for tool-using agents; evaluates evolving/adaptive defenses.
- [Ignored, Not Refused (2026 preprint)](https://arxiv.org/abs/2610.23254): motivates separating “attack did not succeed” from “agent completed the benign task safely” and recording how the attack failed. Treat this as emerging research, not a settled standard.
