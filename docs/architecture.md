# Architecture

Cigua is one engine, a set of use cases in `core/app`, driven from every
surface (CLI, CI, admission, runtime guard, workers). Detection is delegated to
out-of-process plugins; Cigua orchestrates, normalizes, decides (OPA/Rego) and
enforces.

## Layers and the dependency rule

```
frameworks & drivers  →  interface adapters  →  use cases  →  entities
(Envoy, K8s, Knative,     (gRPC/HTTP/CLI handlers,  (application     (pure domain)
 Argo, OTel, OPA SDK)      presenters, gateways,     services)
                           K8s reconcilers)
```

Arrows point inward only. Decided in [ADR-0003](adr/0003-clean-architecture.md).

| Layer | Package | Contains | May import |
|---|---|---|---|
| Entities | `core/domain` | `Finding`, `Verdict`, `Asset`, `Detection`, `Campaign`, `TrustDecision`, `RiskScore`; value objects `Severity`, `Action`, `Category` | stdlib only |
| Use cases | `core/app` | `InspectContent`, `ScanArtifact`, `AdmitArtifact`, `RunCampaign`, `DiscoverAssets`, `EvaluatePosture`, `DecideToolCall`, `ScoreRisk`, `TrustSkill`, `RunBench`, `RunScanBench`, `GateBench`, `Normalize` (pre-pass), `AssessSession` (ADR-0036); shared readers: `MCPServers` and `DecodeJSONC` (agent-config scanner and filesystem inventory) | `core/domain`, `core/ports` |
| Ports | `core/ports` | `DetectorRunner`, `ExtractorRunner`, `PolicyDecider`, `FindingPublisher`, `AssetStore`, `AttestationSigner`, `ArtifactFetcher`, `TargetAdapter`, `ScorecardStore`, `AdvisorySource`, `AdvisoryStore`, `SessionStore`, `ProvenanceStore`, `PlanStore` ([ADR-0040](adr/0040-flow-state-behind-ports.md)), `A2ABindingStore` ([ADR-0048](adr/0048-a2a-ids-bound-to-identity.md)), `ReasoningItemStore` ([ADR-0049](adr/0049-reasoning-items-bound-to-session.md)), `Clock`, `IDGen` | `core/domain` |
| Interface adapters | `adapters/` | `inbound/` (grpc, http Scan API, cli, extproc, reconcilers), `outbound/` (plugin runtime, opa, knative, otel, cosign, k8s, oci) | ports, app, domain |
| Presenters | `adapters/present/` | OCSF JSON, SARIF, CycloneDX, PolicyReport, CLI table/JSON | domain |
| Shared composition | `internal/wiring` | Builds runtime components from configuration for more than one binary (guard config, policy, alerts, session keys) | everything except `cmd/` |
| Shared helpers | `internal/commalist` | Small standard-library helpers that two or more non-core packages need, kept once instead of copied | stdlib only |
| Drivers | `cmd/` | `cigua`, `cigua-guard`, `cigua-operator`, `cigua-worker`, `cigua-broker` | everything (wiring only) |

Enforcement:

- `hack/arch-lint` (stdlib-only Go tool, part of `make ci`) and golangci-lint
  `depguard` rules in `.golangci.yml` reject outward or third-party imports in
  `core/`, and any import of `cmd/`.
- Provenance labels are decided in the core only. `hack/arch-lint` rejects a
  non-test file under `adapters/inbound` or `adapters/present` that names
  `app.ProvenanceOf`, `app.ProvenanceTracker`, `app.FlowFacts`,
  `app.ClassOf` or a provenance label or flow-state type of `core/domain`,
  and both tools reject an import of `adapters/outbound/flowstore` there.
  Inbound adapters report facts (direction, role, `domain.Origin` kinds,
  attributes) instead ([ADR-0016](adr/0016-agent-information-flow-control.md),
  amendment of 2026-12-04).
- Use cases receive ports through constructors; wiring is manual in `cmd/*`
  and `internal/wiring` (no DI framework).
- A helper is written once. Before adding one, check the standard library
  (`cmp.Or`, `slices.Contains`, `slices.Compact`) and `internal/`; a helper
  that two non-core packages need goes in `internal/`, and the core keeps its
  own (it may import only `core/`). The golangci-lint `dupl` check catches
  copied blocks.
- Entities are serialization-agnostic; OCSF mapping lives only in
  `adapters/present/ocsf`.
- Tests: table-driven use-case tests with `core/ports/fakes`; adapter contract
  tests; driver e2e tests on kind.

Languages: **Go** for core, guard, operator, CLI and worker. **Python** for the
plugin SDK. Plugins never link into Go binaries.

## Single sources of truth (DRY)

| Concern | Single source | Reused for |
|---|---|---|
| Contracts | `contracts/proto/*.proto` + `contracts/ocsf-profile/` | Go + Python stubs (buf), JSON Schemas, docs |
| Detection taxonomy | `catalog/detections.yaml` (id, category, severity, OCSF class, OWASP LLM Top 10 2025 and 2026, OWASP Agentic Top 10, MITRE ATLAS) | Verdicts, red-team tagging, model-scan rules, reports, console filters |
| Security profile | CRD `SecurityProfile` | Gateway routes, Scan API, CLI `--profile`, CI action. Same file locally and in-cluster |
| Policy logic | Rego bundle in `policies/rego/`; typed rule inputs in `core/app` (`ToolCallInput`, `ToolCallOutput`) with JSON Schemas in `policies/schemas/` generated from them | Runtime verdicts, tool-call decisions, custom model rules, posture rules, CI gates |
| Admission policy | Generated from `ScanPolicy` / `SecurityProfile` → Kyverno ClusterPolicies | Users never hand-write Kyverno |
| Engine | `core/app` use cases | Every surface |
| Finding model | `core/domain.Finding` | OCSF (bus/SIEM), SARIF (code scanning), PolicyReport (K8s), CLI table |
| Plugin runtime | `adapters/outbound/pluginrt` | Local containers (CLI/CI) or Pods/Jobs (cluster), same `DetectorRunner` port |
| Risk score | `core/app.ScoreRisk` | Red-team reports, asset posture, console |
| Protection risks | `core/app/protection.go` (`ReviewAgentPolicy`, `ReviewProfile`, `ReviewRoute`; posture id `CG-POS-028`) | `cigua coverage`, the console's agent, agents, route and routes pages |
| Decision explanations | `adapters/present/activity.Explain` | The console's record page and timeline, `cigua decisions --format explain`, `GET /v1/export?format=explain` |
| Console read model | `adapters/outbound/consoledata` over the store's `/v1/export`, `/v1/facets`, `/v1/alerts` and `/v1/suppressions` (columns from the field registry), `oscal.Read` beside `oscal.Render`, `app.AuditTrail.Verify`, `app.MatchAdvisories` over the `store.Advisories` cache (the scanners' matcher), `store.FileTrust` or SkillTrusts, `redteam.Builtin()` metadata for the attack library, and for local inventory the `cigua inventory`/`cigua posture` discovery and rules injected as a `Discoverer`; the `/api/v1/` JSON reuses each page's builder ([ADR-0033](adr/0033-console-pages-and-api-tokens.md)) | Console pages; Backstage plugin through `GET /api/v1/coverage` |
| LLM providers | `catalog/providers.yaml` (wire format, path patterns, auth, red-team API, base URL) ([ADR-0037](adr/0037-vendor-integrations.md)) | Guard format detection, `cigua redteam --api`, [providers](providers.md) page (a test checks it names every id) |
| SIEM delivery | `deploy/otel/siem/*.yaml` (OTel Collector pipelines; OCSF CloudEvents as the payload) | Splunk, Elastic, Datadog, Sentinel, SecOps, Security Lake |
| Threat intel | `catalog/ai-packages.yaml` (watchlist), OSV via `AdvisorySource`, local `AdvisoryStore` cache, `app.MatchAdvisories` ([ADR-0011](adr/0011-threat-intel-feed.md)) | Posture CG-POS-012/013, `cigua intel`, daily intel workflow, GitHub Action `intel` input |
| Detector quality | Cigua Bench scorecards (`bench/scorecards/`, `ScorecardStore`), gate in Rego (`cigua/bench/decision`) | Plugin index, CI upgrade gate, `detector: auto` (Phase 10), console |
| Dependency allowlist | `hack/maturity-gate/allowlist.txt` | CI gate for go.mod, Helm chart, plugin index |
| Standard versions | `contracts/VERSIONS` | Codegen, presenters, docs |

## Shift-left: the same controls at every stage

| Stage | Surface | Gate |
|---|---|---|
| Code (laptop) | `cigua` CLI, pre-commit, IDE | Pre-commit fails on High+ |
| AI coding assistants | `cigua guard --local`, Cigua MCP server | Block/redact per profile |
| Build (CI) | GitHub Action / Argo `cigua ci` | Fails on profile thresholds |
| Pre-deploy | Red-team smoke campaign on preview env | Risk score must not regress |
| Admission | Generated Kyverno policies | Deny + PolicyReport |
| Runtime | Gateway + guard + Falco + agent policies | Block/redact/alert |
| Feedback | Operator; `cigua feedback`; `cigua bench check`; shadow detectors (ADR-0035) | Runtime findings become red-team regression cases and CI fixtures; reviewed reports become Bench regression suites; nightly checks raise `bench_regression` alerts; candidates run in shadow before promotion |

## C4 model

The detailed C4 model is in [c4-model.md](c4-model.md). It was checked
against the code on 2026-12-07.

| Level or view | What it shows |
|---|---|
| [System context](c4-model.md#level-1-system-context) | People, the AI systems Cigua protects, and the external systems it uses |
| [Containers](c4-model.md#level-2-containers) | Every binary, chart workload, plugin kind and data store, with ports, protocols and keys ([catalog](c4-model.md#container-catalog), [interfaces](c4-model.md#interfaces-between-containers), [events](c4-model.md#events)) |
| [Components](c4-model.md#level-3-components) | The engine's use cases and its ports with their adapters; the inside of the guard, broker, operator, store, worker, console and CLI |
| [Code](c4-model.md#level-4-code) | The runtime decision path as a class diagram |
| [Dynamic views](c4-model.md#dynamic-views) | Inline request, tool call driven by untrusted content, model admission, red-team campaign, finding to alert and SIEM, credential minting |
| [Deployment](c4-model.md#deployment) | Helm chart workloads, services, NetworkPolicies and volumes; the developer machine |
| [Trust boundaries](c4-model.md#trust-boundaries) | The threat model's boundaries placed on the model |

Points the earlier container view got wrong: OPA runs in process (the guard
embeds the OPA library and the Rego bundle), not as a container; the
operator consumes no events; `cigua-store` is the `cigua-worker` binary with
`-store-dir`; the guard reaches the store only through CloudEvents to
`K_SINK`.

## Contracts (Phase 1)

- **Plugin kinds:** `Detector` (inline gRPC, latency-bound), `Scanner` (batch
  container emitting CloudEvents), `TargetAdapter` (red-team connector, gRPC),
  `InventorySource` (discovery job emitting CycloneDX), `Extractor` (gRPC,
  sandboxed: turns images, audio and documents into text once, before
  detection; [ADR-0014](adr/0014-multimodal-extraction.md)).
- **Inline decision:** the guard fans out to detectors in parallel with
  per-detector deadlines; OPA (`data.cigua.runtime.decision`) combines
  detections with the `SecurityProfile` into ALLOW | BLOCK | REDACT | FLAG.
  `failureMode` defaults to closed for tool calls, open for chat. A detector
  answer received at or after its deadline counts as a failure, so the
  failure mode applies; any detections it carries still count. Budget:
  p95 ≤ 50 ms per detector. A rule's `minDetectors` makes Rego require that
  many distinct detectors to agree (k-of-n).
- **Streamed replies:** buffered by default. With `streaming.mode: windowed`
  the guard switches matching SSE responses to ext_proc STREAMED mode with a
  per-response mode override and releases inspected windows
  (`guard.Stream`, shared by ext_proc and the local proxy;
  [ADR-0031](adr/0031-windowed-streaming-inspection.md)).
- **Events:** CloudEvents with OCSF `data`: `dev.cigua.finding.v1`,
  `dev.cigua.verdict.v1`, `dev.cigua.asset.discovered.v1`,
  `dev.cigua.scan.requested.v1`, `dev.cigua.campaign.completed.v1`,
  `dev.cigua.trust.changed.v1`. Emitted today: `finding.v1`, `decision.v1`
  and `alert.fired.v1`. `verdict.v1`, `asset.discovered.v1`,
  `campaign.completed.v1` and `trust.changed.v1` are reserved: the names are
  kept, but nothing emits them yet ([events in the C4 model](c4-model.md#events)).
- **Typed rule contract:** the tool-call rule's input is `app.ToolCallInput`
  and its output `app.ToolCallOutput`. `adapters/outbound/opa.GenerateSchema`
  turns the input type into a closed JSON Schema
  (`policies/schemas/tool_call_input.json`, regenerated with
  `CIGUA_UPDATE_SCHEMAS=1 go test ./adapters/outbound/opa -run
  TestSchemasMatchTypes`); a package-scope METADATA annotation makes OPA
  type-check every rule of `cigua.agent` against it at load, so a rule that
  reads a field the type lacks fails to load. A test decodes the rule's
  output with unknown fields refused. The bundle is compiled once, and the
  use-case rules are prepared at load.
- **Flow state:** `app.ProvenanceTracker` hashes, extracts and matches
  values; the `ProvenanceStore` port only keeps keyed hashes with label bits
  per session and reports saturation; `PlanStore` keeps declared plans. The
  memory adapter (`adapters/outbound/flowstore`) refuses a new session when
  full of live ones and never evicts; the contract suite
  (`flowstoretest`) is what a shared backend must pass. The JetStream
  adapter (`adapters/outbound/flowstore/jetstream`, `-flow-store=jetstream`,
  ADR-0041) passes it and shares the state across replicas. It writes with
  compare-and-swap, keys names and hashes with the deployment's HMAC key,
  and returns an error for a lost or forged record. Every store error fails
  closed in the core.
- **CRDs** (`cigua.dev/v1beta1`): `CiguaPlugin`, `SecurityProfile`,
  `ScanPolicy`, `GatewayPolicy`, `AgentPolicy`, `RedTeamCampaign`, `AIAsset`,
  `SkillTrust`, and the guard-state kinds `ToolApproval`, `AgentGrant`,
  `GrantUsage` and `AgentQuarantine` ([ADR-0027](adr/0027-shared-guard-state.md)).
  Posture output is `PolicyReport`.

## Scanner output and OCSF

Scanner plugins emit Cigua *scanner findings* (JSON lines on stdout locally,
CloudEvents `dev.cigua.scanner.output.v1` to `K_SINK` in-cluster), not OCSF.
Cigua converts them to OCSF in `adapters/present/ocsf` only, so the OCSF
mapping exists once (ADR-0002) and plugin authors never track OCSF versions.

## Repository layout

See the [README](../README.md#repository-layout). Each top-level folder has a
`README.md` stating its purpose and the phase in which it fills in.

## Changes from the pre-production review of Phase 11 (2026-12-03)

- format detection order is now body (JSON-RPC) first, then the provider path
  table, then generic JSON/text; routes match the normalized path (lower case,
  percent-decoded, no path parameters, dot segments or repeated slashes).
- Bedrock Converse media blocks (bytes and s3Location) are inspected as parts;
  session assessment covers Bedrock, Gemini and Cohere chat; embed/rerank
  calls are excluded from conversation fingerprints. catalog/providers.yaml
  header comment was updated to describe the normalized path.
- the fingerprint now exists for bedrock.converse, bedrock.invoke, gemini and
  cohere; not for paths containing "embed" or ending in /rerank.
- Operator docs for metrics: the model label can be "other"; characters
  outside [A-Za-z0-9._-:/@+] are shown as _ and names are cut to 128 bytes.
- mention strict JSON-RPC envelope (HTTP 400 on ambiguous messages) as a
  behavior clients may notice.
- a windowed stream is kept for the final pass up to DecodeLimits.MaxBytes
  (default 8 MiB); beyond it the stream ends with the protocol's error event
  (Outcome 502). An event with a duplicate key ends the stream the same way.
  The state holding no longer covers oversize streams.
- Bedrock stream replies are decoded whatever the Content-Type; JSON error
  documents and empty bodies pass, anything else is 502. Binary frame payloads
  become parts under the multimodal policy. Chunk envelope fields other than
  bytes are inspected as {"chunk": {...}}. Gemini streamGenerateContent
  without alt=sse (JSON array) is read as a stream; a redaction in it blocks.
  Usage per stream is the largest value reported; amazon-bedrock-
  invocationMetrics is read.
- new limit of 131072 stream events per response; windowed stream size limit
  equals the decode limit.
- eventStreamEvents was replaced by parseEventStream; Response delegates to
  readResponse.
- Targets row says "guard/provider blocks count as resisted"; add "other HTTP
  errors are probe errors, never resistance; 401/404/405/407/410 stop the
  campaign; 408/429/5xx are retried". Gates row: add "fails when no probe
  reached the target or more probes errored than --max-probe-errors (default
  0)". Mention --refusal-status for custom targets.
- new port sentinel ports.ErrTargetUnusable (TargetAdapter.Send);
  RunCampaign.MaxProbeErrors; RiskScore.Errored; gate input contract is now
  risk{value,attempted,succeeded,errored,total} plus max_probe_errors.
- outbound/targets reads the HTTP status in one place (Options.postSigned)
  with retries; Options.RefusalStatuses; Bedrock.Validate;
  targets.ParseRefusalStatuses. A test in adapters/outbound/targets imports
  adapters/inbound/guard to keep block-reply recognition in step.
- red-team CLI gains --max-probe-errors and --refusal-status; exit code 2 for
  target configuration errors.
- 0."
- docs/providers.md red-team examples stay valid; note that Bedrock needs
  AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY set or the command exits 2.
- QuarantineStore gained Expire (conditional delete of an expired runtime
  entry); quarantine expiry is handled by a background worker in core/app
  (Quarantines.Wait drains it), not on the request path.
- POST /v1/plan can be refused with 'this agent has too many live plans' or
  'the plan registry is full of live plans'.
- kubestate quarantine Put is an upsert; ListQuarantines reports source api
  for guard-written entries and crd for hand-made ones; pluginrt counts
  detector deadline failures toward degradation (ADR-0019).
- Guard RBAC: Expire uses get and delete on agentquarantines, the same verbs
  Lift and Put already need (Put now also needs update).
- an expired request 'cannot be decided (409)' is now 410; add the 24 h
  retention, the 100 pending per agent cap and that keys bound to an identity
  pattern list and decide only their agents' approvals.
- CHANGELOG.md Unreleased, existing entry 'refused with `approval has expired`
  (409)': the status is now 410.
- ports.ApprovalSelector and ports.ApprovalPruner are optional capabilities of
  an ApprovalStore; store.MemoryApprovals implements both, kubestate.Store
  neither yet.
- store.MemoryApprovals is indexed by call hash and agent and supports Select
  and Prune; Scan API decide status codes 404/409/410/403/503.
- a successful decision still writes one approval.approve record.
- replace 'If every named backend fails, the plugin returns an error and the
  profile's failure mode applies.' with: 'A backend that fails (unreachable,
  401/429/5xx, unreadable or incomplete answer, no answer before the deadline)
  is an error when it is the only enabled backend for one of its ids and no
  detection was found, so the profile's failure mode applies; a failure
  another backend covers is logged. Detections that were found are always
  returned. Cloud round trips often exceed the 200 ms default: raise
  detectorTimeoutMs on routes that use this plugin. Details: plugins/cloud-
  guardrails/README.md.' Also add '[-grace 10s]' to the usage line if flags
  are listed.
- cloud-guardrails chunks Azure and OpenAI input (10,000 characters, 1,000
  overlap, 16 chunks, 8 in flight), keeps a per-backend rate-limit circuit,
  and drains on SIGTERM.
- no status change; if the plugin is listed, link plugins/cloud-
  guardrails/README.md (new file).
- add the two backlog lines under deferred, plus the CG-PI-002 item under
  new_issues.
- document per-channel retry (30s doubling to 15m, 6 attempts), the
  alert_delivered / alert_delivery_failed decision kinds, the 'may hold the
  alert: not sent again' outcome for Jira/GitHub/ServiceNow, no redirects, the
  15s bound per notification, and the URL rules (https; http only for loopback
  or webhook/cloudevents at *.svc). The documented bus example http://broker-
  ingress.knative-eventing.svc/... stays valid.
- alert state is no longer memory-only; it is rebuilt from alert_fired /
  alert_delivered / alert_delivery_failed events in the decision store on the
  first evaluation, so Alerts.Log must publish to Alerts.DecisionStore.
  domain.AlertDeliveryError (Unknown, RetryAfter) is the contract between a
  notifier and the evaluator.
- events.AlertChannels gained Timeout (default 15s) and Check(name); delivery
  classifies ticket creates as non-idempotent.
- add the deferred line (lookup before create for Jira, GitHub, ServiceNow).
- deploy/helm/cigua/values.yaml comment near line 96 (alert channels): mention
  that URLs must be https except loopback and *.svc webhook/cloudevents.
- results are per generation. Say: a one-shot campaign runs once per spec
  generation and is not re-run when its Workflow is removed; status is cleared
  on a spec change and LastRunSucceeded is Unknown (Pending/Running) until a
  run of the new spec finishes; scheduled runs carry the cigua.dev/campaign-
  generation annotation.
- list the conditions. LastRunSucceeded reasons: Pending, Running, Reported,
  GateFailed, NoReport, RunLost. Ready reasons: Reconciled, NameConflict (an
  object named cigua-rt-<campaign> exists that the campaign does not control:
  remove or rename it), ArgoNotInstalled (install the Argo Workflows CRDs;
  retried every minute).
- Upgrade note (CHANGELOG or docs/red-teaming.md): the first reconcile after
  the upgrade updates each campaign CronWorkflow once to add
  spec.workflowMetadata.annotations; results of scheduled runs started before
  that are not counted. To re-run a one-shot campaign, change its spec.
- RedTeamCampaign reconciler writes Ready and LastRunSucceeded conditions and
  writes only on change.
- add that `fail_open` covers outages only, a refused request (bad key, wrong
  URL, 501) raises `CiguaConfigError` regardless, and a reply without a known
  action is never allow.
- a string result is returned redacted; a non-string result with a redact
  verdict raises `CiguaBlocked`.
- 'a block or redact verdict trips the guardrail (guardrails cannot rewrite
  text)'.
- '`pre_call` redacts messages, including the text parts of multimodal
  content; `post_call` redacts the reply; texts are scanned concurrently
  (`max_concurrency`, default 8); streamed replies and non-text parts are not
  inspected'.
- '`UserPromptSubmit` (block, also on redact), `PreToolUse` (deny),
  `PostToolUse` (every string of the output inspected; blocked or redacted
  strings replaced in the tool's own output shape; all withheld and the run
  stopped when no string can be singled out or there is no verdict); the hooks
  fail closed themselves, `on_failure="block"` still recommended'.
- sdk/README.md and sdk/python/README.md are already updated in the commits
  (error table, redact table, LiteLLM, Claude hooks, connection reuse and
  Retry-After).
- Makefile / ci.yml (integrator): add `sh actions/tests/install_test.sh && sh
  actions/tests/templates_test.sh` to `make ci`; without it nothing catches an
  installer edit that leaves the four pinned hashes stale (templates then fail
  closed for users).
- Any later edit to actions/install-cigua.sh (including a merge) must update
  the SHA-256 in the four templates; templates_test.sh prints the expected
  value. Current pin:
  e58a969dc4316ba5c7b9aca06d21bc79db83906b681da17929ef3abf0d8ba40d.
- the example `--set guard.sink=http://cigua-siem:8088/events` no longer works
  unauthenticated. Replace with: set `CIGUA_SIEM_AUTHORIZATION` on the
  collector (e.g. `Basic <base64 of cigua:TOKEN>`), point the sink at
  `http://cigua:TOKEN@cigua-siem:8088/events`, mount a volume at
  `CIGUA_SIEM_QUEUE_DIR`; state that events queue on disk and are retried, and
  that Sentinel and SecOps have the disk queue but no exporter retry setting.
- replace 'checks checksums.txt, and its cosign signature when cosign is
  present' with: checksum and cosign signature are both required (opt-out
  `CIGUA_INSECURE_SKIP_SIGNATURE=1`); templates verify the installer against a
  pinned SHA-256; Tekton image has no default.
- the SIEM e2e still has not run against a real collector locally;
  hack/README.md entry for e2e/siem.sh should mention the authentication and
  queue checks.
- CHANGELOG.md line 81 says 'checksum and optional cosign check': now
  mandatory.
