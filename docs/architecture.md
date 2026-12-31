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
| Use cases | `core/app` | `InspectContent`, `ScanArtifact`, `AdmitArtifact`, `RunCampaign`, `DiscoverAssets`, `EvaluatePosture`, `ImportFindings` (another tool's findings onto the catalog, B282), `DecideToolCall`, `ScoreRisk`, `TrustSkill`, `RunBench`, `RunScanBench`, `GateBench`, `Calibrate` (sweeps to profile thresholds, B279), `Normalize` (pre-pass), `AssessSession` (ADR-0036), `Correlate` (the entity graph and incidents over stored records, ADR-0081), `Playbooks` (response playbooks, Phase 18.6), `ApproveToolCalls`, `Alerts`, `Suppressions`, `AuditTrail`, `Feedback`, `MintCredential`, `ReasoningBindings`, `ReportCompliance`, `CheckBench`, `RunGuardBench`, `ExtractParts`, `SyncIntel`, `SyncIndicators`, `SkillIndicators`, `SkillJudging`; shared readers: `MCPServers` and `DecodeJSONC` (agent-config scanner and filesystem inventory) | `core/domain`, `core/ports` |
| Ports | `core/ports` | `DetectorRunner`, `ExtractorRunner`, `ScannerRunner`, `UnreadFiles`, `SkillSource`, `SkillJudge`, `SecretPatterns`, `PolicyDecider`, `FindingPublisher`, `AssetStore` (the operator's AIAssets, `inventory.AIAssets`, B214), `InventorySource`, `PartialInventorySource`, `FindingImporter` (SARIF 2.1.0, `sarif.Importer`, B282), `AttestationSigner`, `ArtifactFetcher`, `TargetAdapter`, `ScorecardStore`, `AdvisorySource`, `AdvisoryStore`, `SessionStore`, `ProvenanceStore`, `PlanStore` ([ADR-0040](adr/0040-flow-state-behind-ports.md)), `A2ABindingStore` ([ADR-0048](adr/0048-a2a-ids-bound-to-identity.md)), `ReasoningItemStore` ([ADR-0049](adr/0049-reasoning-items-bound-to-session.md)), `SessionSeenStore`, `TrustStore`, `ApprovalStore` (with the optional `ApprovalSelector` and `ApprovalPruner`), `QuarantineStore`, `GrantStore`, `SuppressionStore`, `AlertNotifier`, `DecisionPublisher`, `FeedbackStore`, `IndicatorSource`, `IndicatorStore`, `PackageNameIndex`, `AuditStore`, `Auditor`, `CheckpointAnchor`, `AnchorReceiptStore`, `CredentialBroker`, `PlaybookRunStore`, `PolicyMarkStore`, `Clock`, `IDGen` | `core/domain` |
| Interface adapters | `adapters/` | `inbound/` (`cli`, the `guard` engine, `extproc`, `proxy`, the `httpapi` Scan API, the `events` receiver, the `k8s` reconcilers, `console`), `outbound/` (`pluginrt` plugin runtime, `opa`, `kyverno`, `argo`, `events` publisher, `attest`, `audit`, `registries`, `inventory`, `intel`, `indicators`, `targets`, `credentials`, `flowstore`, `sessionstore`, `kubestate`, `store`, `findingstore`, `feedbackfile`, `gatefile`, `gitrev`, `evidence`, `containment`, `consoledata`, `scanapi`, `skillsource`, `skilljudge`, `unreadfiles`, `sys`) | ports, app, domain |
| Presenters | `adapters/present/` | OCSF JSON, SARIF (render, and read for `cigua import sarif`), CycloneDX (render, and read for `cigua inventory --aibom`), Kubescape JSON reports (read for `cigua import kubescape` and `cigua posture --kubescape`, ADR-0073), PolicyReport, OSCAL assessment results (render, and read for the console), AI system cards, decision events and their explanations (`activity`), CLI table/JSON | domain |
| Shared composition | `internal/wiring` | Builds runtime components from configuration for more than one binary (guard config, policy, alerts, session keys) | everything except `cmd/` |
| Shared helpers | `internal/commalist`, `internal/atomicfile`, `internal/keyfile`, `internal/httpjson` | Small helpers that two or more non-core packages need, kept once instead of copied: comma lists, the temporary-file-and-rename write every file store uses (B479), the white space dropped around a key file (B512), and the JSON reply of the inbound HTTP APIs | stdlib only |
| Drivers | `cmd/` | `cigua`, `cigua-guard`, `cigua-operator`, `cigua-worker`, `cigua-broker` | everything (wiring only) |

Enforcement:

- `hack/arch-lint` (stdlib-only Go tool, part of `make ci`) and golangci-lint
  `depguard` rules in `.golangci.yml` reject outward or third-party imports in
  `core/`. The depguard rule `no-cmd-imports` rejects any import of `cmd/`.
- Both tools reject anything but the standard library in a package under
  `internal/` other than `wiring`, so any adapter, presenter or binary can
  use one without a cycle ([ADR-0003](adr/0003-clean-architecture.md),
  amendment of 2026-12-28).
- Provenance labels are decided in the core only. `hack/arch-lint` rejects a
  non-test file under `adapters/inbound` or `adapters/present` that names
  `app.ProvenanceOf`, `app.ProvenanceTracker`, `app.FlowFacts`,
  `app.ClassOf` or a provenance label or flow-state type of `core/domain`,
  and both tools reject an import of `adapters/outbound/flowstore` there.
  Inbound adapters report facts (direction, role, `domain.Origin` kinds,
  attributes) instead ([ADR-0016](adr/0016-agent-information-flow-control.md),
  amendment of 2026-12-04).
- Test helpers stay in tests: both tools reject a non-test file that imports
  `core/ports/fakes`, `credtest`, `flowstoretest` or `sessionstoretest`,
  except inside those helpers ([ADR-0003](adr/0003-clean-architecture.md),
  amendment of 2026-12-11, B432).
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

Languages: **Go** for core, guard, operator, CLI, worker and broker. **Python** for
the plugin SDK; **Go**, **TypeScript** and Python for the generated Scan API
clients in `sdk/`. Plugins run in their own process. Two parts of the reference
scanners are compiled into `cigua`: the rules of the agent-config scanner
(`plugins/agent-config-scanner/rules`), which `cigua` starts as a child process
of itself and which the guard and the skill judge read for tool orders and
secret patterns, and the pickle scanner's script, embedded and run with Python.

## Single sources of truth (DRY)

| Concern | Single source | Reused for |
|---|---|---|
| Contracts | `contracts/proto/cigua/plugin/v1/plugin.proto` + `contracts/schemas/` (scanner finding) + `contracts/oscal/` (vendored OSCAL schema); `contracts/ocsf-profile/` is still empty | Go stubs (buf, `make proto`), Python stubs (`make proto-python`), JSON Schemas, docs ([plugin contract reference](reference/plugin-contract.md), generated from the descriptor set) |
| Detection taxonomy | `catalog/detections.yaml` (id, category, severity, OCSF class, OWASP LLM Top 10 2025 and 2026, OWASP Agentic Top 10, MITRE ATLAS) | Verdicts, red-team tagging, model-scan rules, reports, console filters |
| Security profile | CRD `SecurityProfile` | Gateway routes, Scan API, CLI `--profile`, CI action. Same file locally and in-cluster |
| Policy logic | Rego bundle in `policies/rego/`; typed rule inputs in `core/app/contract.go` (`RuntimeInput`, `ToolCallInput`, `PostureInput` and the gates' inputs; `ToolCallOutput`) with JSON Schemas in `policies/schemas/` generated from them | Runtime verdicts, tool-call decisions, custom model rules, posture rules, CI gates |
| Admission policy | Generated from `ScanPolicy` → Kyverno `ImageValidatingPolicy` (`adapters/outbound/kyverno`) | Users never hand-write Kyverno |
| Engine | `core/app` use cases | Every surface |
| Bounded parallel work in the core | `core/app/fanout.go` (`ForEach`: every item runs, started in order, at most a limit at a time; `forEachUntil`: the same with a stop rule, `stopOnDone` at a cancellation or `stopOnError` after a failure). What started is waited for and kept; what did not start is reported as such, never as done | A detector's windows and the skill judge (`stopOnDone`), red-team campaigns (`stopOnError`), part extraction, the parts of a structured value, alert rules, the three benches (`ForEach`) |
| Route configuration | `guard.Route` (profile, protocols, MCP authorization, credential audience), resolved once per call of the guard engine from one configuration snapshot (`Engine.Routes`, the wiring snapshot's `route`; B366), and once per exchange by ext_proc and the local proxy at request headers (`Engine.Resolve`, kept in `Meta.Config`), so a reload between the header, body and reply phases of one request cannot mix two configurations (B553) | ext_proc, the local proxy, the Scan API, the MCP server, windowed streams (every window and the final pass) |
| Finding model | `core/domain.Finding` | OCSF (bus/SIEM), SARIF (code scanning), PolicyReport (K8s), CLI table |
| Plugin runtime | `adapters/outbound/pluginrt` | Local processes and containers (CLI/CI); the reference scanners are looked for beside the binary, then on PATH, and a `go install`ed `cigua` falls back to itself for the agent-config scanner and to its embedded, hash-checked pickle script (ADR-0078); in the cluster, detector and extractor Deployments and the scanner Jobs the worker launches (`JobScanners`, B274), behind the same `DetectorRunner` and `ScannerRunner` ports |
| Files no scanner read | `core/domain.UnreadFormat` (the name and content of a file against `ModelFormat`s and each scanner's `ReadClaim`s), `catalog/model-formats.yaml`, `adapters/outbound/unreadfiles` behind `ports.UnreadFiles`, the claims in `ports.ScannerRef.Reads` from the plugins file's `reads` | `ScanArtifact` adds `CG-SC-011` (low) to the findings of a scan of files; `severity` in a profile rule raises it in `ci.rego` ([ADR-0018](adr/0018-coverage-honesty.md)) |
| Line breaks that a skill's text lost | `plugins/agent-config-scanner/rules`: `skillrelined.go` puts them back before any rule reads a `SKILL.md` or a document of the skill (front matter, headings, items, blocks of code; an ordinary text is unchanged, a finding has the line of the text as written), `skillstatements.go` finds the statements of code on one line | `CG-SC-006` |
| Instructions of a skill read as orders ([ADR-0085](adr/0085-skill-instructions-read-as-orders.md)) | `plugins/agent-config-scanner/rules`: `skillinstructions.go` (prose cut into sentences), `skillwords.go` (the classes a word can stand for), `skillorders.go` (the eleven combinations) | `CG-SC-006` |
| Hook programs of coding assistants | `plugins/agent-config-scanner/rules`: `hookprogram.go` (which file of the scanned folder a hook command names, opened through `os.Root`), `hookflow.go` (the JSON input followed to a shell or an interpreter, on the lexer and sink tables of the skill rules), `hookopen.go` (malformed input that lets a call go on) | `CG-SC-004` for a static risk in a program, `CG-SC-015` (low) for programs that were not read |
| LLM skill judge (opt-in, ADR-0077) | `core/app.SkillJudging` (skip test, plan, one request per skill, a bounded pool; raise-only findings `CG-SC-012` to `CG-SC-014`), `core/domain` (`SecretFile`, `PlanJudgePayload`, `CleanJudgeText`, `RedactSecrets` and `HighEntropySpans`, which take secret-like values out of every text before it is sent, `WorstFillBytes`, which bounds the estimate for whichever files a run sends), `ports.SkillSource`, `ports.SkillJudge` and `ports.SecretPatterns` (the secret rules' patterns, implemented by `plugins/agent-config-scanner/rules.Secrets`), `core/app/skillplace.go` (a finding's location placed among the skills in every form it can be read, failing closed, the names that a skill lists kept as hashes, and a held-back file held back under every listed name), `adapters/outbound/skillsource` (the walk and the read of a skill's files, no link followed, each file with an identity that its other names share and a stamp of its last change, a file that changed since the listing refused, also at the same size; the listing is taken before the scanners run; `Place` names a path with its links followed and in Unicode NFC, reading nothing), `adapters/outbound/skilljudge` (the Messages API client without an SDK, the rubric, prices, the spending ledger), `cmd/cigua/wire_judge.go` (flags, summary, report), `cigua skill judge-estimate` | `cigua scan`, `ci`, `skill evaluate` with `--judge claude`; `hack/eval/skill-judge` |
| Risk score | `core/app.ScoreRisk` | Red-team reports, asset posture, console |
| Protection risks | `core/app/protection.go` (`ReviewAgentPolicy`, `ReviewProfile`, `ReviewRoute`, and `ReviewProfileWith` for a profile with its threshold and admission risks; posture id `CG-POS-028`) | `cigua coverage`, the console's agent, agents, route and routes pages |
| What an injection finding does ([ADR-0088](adr/0088-injection-findings-restrict.md)) | `core/domain.InjectionPolicy` (the two settings), `core/app/injection.go` (which text the settings cover, when a mark would hold nothing), `LabelFlagged` in the provenance store and the hit `flagged_session` in `flow.rego`; `adapters/inbound/guard/origin.go` says who wrote a text; `internal/wiring` warns at start and reload |
| Detector admission and coverage | `internal/wiring.CoverageFiles.Detectors` (the one walk of the plugins file through `plugins/index.yaml`: admission marked, shadows left out, a probe's answer over the index's version), `core/app.ComputeCoverage` (status, labels, the profile's `spec.detectors.source`), `core/app.Refusal` and `core/app.Uncredited` (bring your own, refused) ([ADR-0079](adr/0079-bring-your-own-detector.md)) | `cigua coverage`, the operator's review, the console's coverage, detection, route and agent pages, `cigua compliance` detection evidence |
| Entity graph, incidents and their priority | `core/app` `BuildGraph`, `Correlate`, `ScoreIncident`; words for them in `adapters/present/incident` | The console's Incidents, graph and asset pages, `cigua correlate`, the OCSF 2005 export |
| Decision explanations | `adapters/present/activity.Explain` | The console's record page and timeline, `cigua decisions --format explain`, `GET /v1/export?format=explain` |
| Console read model | `adapters/outbound/consoledata` over the store's `/v1/export`, `/v1/facets`, `/v1/alerts` and `/v1/suppressions` (columns from the field registry), `oscal.Read` beside `oscal.Render`, `app.AuditTrail.Verify`, `app.MatchAdvisories` over the `store.Advisories` cache (the scanners' matcher), `store.FileTrust` or SkillTrusts, `redteam.Builtin()` metadata for the attack library, and for local inventory the `cigua inventory`/`cigua posture` discovery and rules injected as a `Discoverer`; the `/api/v1/` JSON reuses each page's builder ([ADR-0033](adr/0033-console-pages-and-api-tokens.md)) | Console pages; Backstage plugin through `GET /api/v1/coverage` |
| LLM providers | `catalog/providers.yaml` (wire format, path patterns, auth, red-team API, base URL) ([ADR-0037](adr/0037-vendor-integrations.md)) | Guard format detection, `cigua redteam --api`, [providers](providers.md) page (a test checks it names every id) |
| SIEM delivery | `deploy/otel/siem/*.yaml` (OTel Collector pipelines; OCSF CloudEvents as the payload) | Splunk, Elastic, Datadog, Sentinel, SecOps, Security Lake |
| Reference pages | The binaries' own flag help, the generated CRDs, `catalog/detections.yaml`, `values.yaml` and its comments, the `prometheus.New*` calls, the plugin contract's descriptor set (`contracts/gen/descriptor-set.binpb`, written by `make proto`) | `docs/reference/` (CLI, server flags, CRD fields, catalog, Helm values, metrics, plugin contract), written by `hack/refgen`; `make reference-check` in `make ci` fails on a stale page |
| Threat intel | `catalog/ai-packages.yaml` (watchlist), OSV via `AdvisorySource`, local `AdvisoryStore` cache, `app.MatchAdvisories` ([ADR-0011](adr/0011-threat-intel-feed.md)) | Posture CG-POS-012/013, `cigua intel`, daily intel workflow, GitHub Action `intel` input |
| Indicators of known malicious skills ([ADR-0086](adr/0086-skill-indicator-feed.md)) | `core/domain/indicator.go` (digests, normal form, near copies), `core/app/indicators.go` and `indicatoraddr.go` (match and sync) behind `IndicatorSource`, `IndicatorStore` and `SkillSource.Raw`, `adapters/outbound/indicators` (the format, the signature check with cosign or a key, the cache), `hack/skill-feed` (records to feed) | `CG-SC-016` in `cigua scan`, `cigua ci` and the other commands that scan files, added by `ScanArtifact` beside the scanners; `cigua intel sync --indicators`. Not in the cluster worker. No feed is published yet |
| Red-team reply reading | `targets.Options.postSigned` and `refusal` in `adapters/outbound/targets`, the one place a target's HTTP status is read | Every built-in target; the `RedTeamCampaign` CRD's CEL rule for `refusalStatuses` (kept equal by `TestCRDRefusalStatusesAgreeWithTheCLI`); the guard's block replies (a test runs the real `adapters/inbound/guard` engine as the target) |
| Detector quality | Cigua Bench scorecards (`bench/scorecards/`, `ScorecardStore`), gate in Rego (`cigua/bench/decision`) | Plugin index, CI upgrade gate, `detector: auto` (`app.SelectDetectors` in the guard and `cigua coverage`, B260), console |
| Dependency allowlist | `hack/maturity-gate/allowlist.txt` | CI gate for go.mod, Helm chart, plugin index |
| Standard versions | `contracts/VERSIONS` | Codegen, presenters, docs |

## Shift-left: the same controls at every stage

| Stage | Surface | Gate |
|---|---|---|
| Code (laptop) | `cigua` CLI, pre-commit, IDE | Pre-commit fails on High+ |
| AI coding assistants | `cigua guard --local`, Cigua MCP server | Block/redact per profile |
| Build (CI) | GitHub Action and CI templates (GitLab, Azure DevOps, Jenkins, Bitbucket, Tekton) running `cigua ci` | Fails on profile thresholds |
| Pre-deploy | Red-team smoke campaign on preview env | Risk score must not regress |
| Admission | Generated Kyverno policies | Deny + PolicyReport |
| Runtime | Gateway + guard + Falco + agent policies | Block/redact/alert |
| Feedback | Operator; `cigua feedback`; `cigua bench check`; `cigua bench calibrate`; shadow detectors; the score-drift alert (ADR-0035) | Runtime findings become red-team regression cases and CI fixtures; reviewed reports (two reviewers for high-severity ids, reporter bursts and label flips) become Bench regression suites; nightly checks raise `bench_regression` alerts; score drift raises `CiguaDetectionScoreDrift`; sweeps become a profile threshold change to review; candidates run in shadow before promotion |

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
  many distinct detectors to agree (k-of-n). A rule's `detector: auto`
  counts only the detector with the best Bench scorecard for the id whose
  measured p95 fits the profile's `detectorTimeoutMs`; the guard resolves
  it when profiles load and when a plugin describes itself or the scorecards change (`app.SelectDetectors`, B260, B489).
  A scorecard of another version never qualifies, and a bring-your-own
  detector (not a `reference` plugin of the plugin index, or a `+byo`
  build) qualifies only on a scorecard of its exact build. A profile with
  `spec.detectors.source: admitted` sends such a detector no traffic: the ids
  only it checks are unchecked, so the failure mode applies
  (`app.admittedRefs`, [ADR-0079](adr/0079-bring-your-own-detector.md)). The
  guard reads the plugin index once at start (`wiring.PluginIndexPath`).
- **Streamed replies:** buffered by default. With `streaming.mode: windowed`
  the guard switches matching token streams (SSE, Bedrock event streams, NDJSON) to
  ext_proc STREAMED mode with a per-response mode override and releases
  inspected windows (`guard.Stream`, shared by ext_proc and the local proxy;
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
  use-case rules are prepared at load. Admission (`app.AdmissionInput`),
  the CI gate (`app.CIGateInput`), the red-team gate
  (`app.RedTeamGateInput`) and the Bench gate (`app.BenchGateInput`) have
  typed inputs and schemas the same way, and so do the runtime rule
  (`app.RuntimeInput`) and posture (`app.PostureInput`), whose types are
  converted to the rule's map without a JSON round trip; content attributes
  and asset properties stay open string maps (B140). The CI gate input also carries each finding's
  fingerprint and path, what the Go side found accepted (`known`: the
  baseline, or existing at `--new-since`), the exceptions and the scan's
  day, and `ci.rego` decides on them ([ADR-0076](adr/0076-ci-baseline-exceptions-new-only.md)).
- **Flow state:** `app.ProvenanceTracker` hashes, extracts and matches
  values; the `ProvenanceStore` port only keeps keyed hashes with label bits
  per session and reports saturation, and keeps beside them where each value
  was first seen (identifiers only, read by no decision; ADR-0016 amendment
  13); `PlanStore` keeps declared plans. The
  memory adapter (`adapters/outbound/flowstore`) refuses a new session when
  full of live ones and never evicts; the contract suite
  (`flowstoretest`) is what a shared backend must pass. The JetStream
  adapter (`adapters/outbound/flowstore/jetstream`, `-flow-store=jetstream`,
  ADR-0041) passes it for flow state, plans, A2A bindings and reasoning
  items and shares them across replicas; it bounds reasoning items
  store-wide with a counted index, one entry per agent, session and model
  (ADR-0049 amendment 2), and per agent identity with the same index in one
  key per agent (amendment 3, `-reasoning-max-per-agent`). It also tells which
  replica sees a session first (`ports.SessionSeenStore`), so the guard
  counts `cigua_tool_call_sessions_total` once across replicas (ADR-0041
  amendment 6). It writes with
  compare-and-swap, keys names and hashes with the deployment's HMAC key,
  and returns an error for a lost or forged record. Every store error fails
  closed in the core.
- **Optional port capabilities:** a use case may test a store for an
  extra interface and fall back without it. `ports.ApprovalSelector` and
  `ports.ApprovalPruner` let an `ApprovalStore` filter and prune in place;
  `store.MemoryApprovals` and `kubestate.Store` have both: with shared state
  one agent's `ToolApproval` resources are listed by label, and finished ones
  are pruned (B86).
- **Errors in port contracts:** `ports.ErrConflict` (a shared store lost a
  compare-and-swap; the caller fails closed); `ports.ErrTargetUnusable`
  (wrapped by `TargetAdapter.Send` when the credentials, URL or model are
  wrong; `RunCampaign` sends no further probe and records the rest as
  errored); `domain.AlertDeliveryError` (returned by an `AlertNotifier`:
  `RetryAfter` delays the next attempt, `Unknown` means the channel may
  hold the alert and it is not sent again; the shipped channels never set
  `Unknown`).
- **Alert state** (firings, cooldowns, delivery attempts) is rebuilt at the
  first evaluation from the `alert_fired`, `alert_delivered` and
  `alert_delivery_failed` events in the decision store, so `Alerts.Log`
  must write to the store that `Alerts.DecisionStore` reads, and
  `Alerts.Retention` is that store's retention: `Validate` refuses a rule
  whose cooldown or retry window outlives it (B104).
- **CRDs** (`cigua.dev/v1beta1`): `CiguaPlugin`, `SecurityProfile`,
  `ScanPolicy`, `GatewayPolicy`, `AgentPolicy`, `RedTeamCampaign`, `AIAsset`,
  `SkillTrust`, `ResponsePlaybook`, and the guard-state kinds `ToolApproval`, `AgentGrant`,
  `GrantUsage` and `AgentQuarantine` ([ADR-0027](adr/0027-shared-guard-state.md)).
  Posture output is `PolicyReport`.

## Scanner output and OCSF

Scanner plugins emit Cigua *scanner findings* (JSON lines on stdout locally
and in the scanner Jobs the worker launches, which it reads from the pod log;
or CloudEvents `dev.cigua.scanner.output.v1` to `K_SINK` in-cluster), not
OCSF.
Cigua converts them to OCSF in `adapters/present/ocsf` only, so the OCSF
mapping exists once (ADR-0002) and plugin authors never track OCSF versions.

## Repository layout

See the [README](../README.md#repository-layout). Each top-level folder has a
`README.md` stating its purpose and the phase in which it fills in.
