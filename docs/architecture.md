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
| Use cases | `core/app` | `InspectContent`, `ScanArtifact`, `AdmitArtifact`, `RunCampaign`, `DiscoverAssets`, `EvaluatePosture`, `DecideToolCall`, `ScoreRisk`, `TrustSkill`, `RunBench`, `RunScanBench`, `GateBench`, `Normalize` (pre-pass), `AssessSession` (ADR-0036) | `core/domain`, `core/ports` |
| Ports | `core/ports` | `DetectorRunner`, `ExtractorRunner`, `PolicyDecider`, `FindingPublisher`, `AssetStore`, `AttestationSigner`, `ArtifactFetcher`, `TargetAdapter`, `ScorecardStore`, `AdvisorySource`, `AdvisoryStore`, `SessionStore`, `Clock`, `IDGen` | `core/domain` |
| Interface adapters | `adapters/` | `inbound/` (grpc, http Scan API, cli, extproc, reconcilers), `outbound/` (plugin runtime, opa, knative, otel, cosign, k8s, oci) | ports, app, domain |
| Presenters | `adapters/present/` | OCSF JSON, SARIF, CycloneDX, PolicyReport, CLI table/JSON | domain |
| Drivers | `cmd/` | `cigua`, `cigua-guard`, `cigua-operator`, `cigua-worker` | everything (wiring only) |

Enforcement:

- `hack/arch-lint` (stdlib-only Go tool, part of `make ci`) and golangci-lint
  `depguard` rules in `.golangci.yml` reject outward or third-party imports in
  `core/`, and any import of `cmd/`.
- Use cases receive ports through constructors; wiring is manual in
  `cmd/*/wire.go` (no DI framework).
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
| Detection taxonomy | `catalog/detections.yaml` (id, category, severity, OCSF class, OWASP LLM Top 10 2025, OWASP Agentic Top 10, MITRE ATLAS) | Verdicts, red-team tagging, model-scan rules, reports, console filters |
| Security profile | CRD `SecurityProfile` | Gateway routes, Scan API, CLI `--profile`, CI action. Same file locally and in-cluster |
| Policy logic | Rego bundle in `policies/rego/` | Runtime verdicts, tool-call decisions, custom model rules, posture rules, CI gates |
| Admission policy | Generated from `ScanPolicy` / `SecurityProfile` → Kyverno ClusterPolicies | Users never hand-write Kyverno |
| Engine | `core/app` use cases | Every surface |
| Finding model | `core/domain.Finding` | OCSF (bus/SIEM), SARIF (code scanning), PolicyReport (K8s), CLI table |
| Plugin runtime | `adapters/outbound/pluginrt` | Local containers (CLI/CI) or Pods/Jobs (cluster), same `DetectorRunner` port |
| Risk score | `core/app.ScoreRisk` | Red-team reports, asset posture, console |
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

## Container view (C4)

```mermaid
flowchart LR
  subgraph Left[Shift-left]
    CLI[cigua CLI + pre-commit]
    CI[CI action / Argo]
    LG[local guard for AI coding assistants]
  end
  subgraph Core[Cigua core library<br/>clean-arch use cases]
  end
  subgraph Cluster[Kubernetes]
    EG[Envoy Gateway / Istio waypoint]
    GU[cigua-guard<br/>ext_proc + Scan API]
    OPA[OPA]
    OP[cigua-operator]
    WK[cigua-worker<br/>Argo + KEDA]
    KY[Kyverno<br/>generated policies]
    SP[SPIRE]
    FA[Falco]
    BR[Knative Broker]
    ST[cigua-store<br/>findings + decisions]
    CO[cigua-console<br/>behind gateway OIDC]
  end
  DET[Detector plugins]
  SCN[Scanner / TargetAdapter / Inventory plugins]
  OT[OTel Collector → SIEM / Prometheus / Jaeger]
  CLI & CI & LG --> Core
  GU & OP & WK --> Core
  EG <--> GU --> DET
  GU --> OPA
  WK --> SCN
  OP --> KY
  SP --> EG
  GU & WK & FA --> BR --> OP
  BR --> OT
  GU --> ST
  EG --> CO
  CO --> GU & ST
```

## Contracts (Phase 1)

- **Plugin kinds:** `Detector` (inline gRPC, latency-bound), `Scanner` (batch
  container emitting CloudEvents), `TargetAdapter` (red-team connector, gRPC),
  `InventorySource` (discovery job emitting CycloneDX), `Extractor` (gRPC,
  sandboxed: turns images, audio and documents into text once, before
  detection; [ADR-0014](adr/0014-multimodal-extraction.md)).
- **Inline decision:** the guard fans out to detectors in parallel with
  per-detector deadlines; OPA (`data.cigua.runtime.decision`) combines
  detections with the `SecurityProfile` into ALLOW | BLOCK | REDACT | FLAG.
  `failureMode` defaults to closed for tool calls, open for chat. Budget:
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
  `dev.cigua.trust.changed.v1`.
- **CRDs** (`cigua.dev/v1beta1`): `CiguaPlugin`, `SecurityProfile`,
  `ScanPolicy`, `GatewayPolicy`, `AgentPolicy`, `RedTeamCampaign`, `AIAsset`,
  `SkillTrust`. Posture output is `PolicyReport`.

## Scanner output and OCSF

Scanner plugins emit Cigua *scanner findings* (JSON lines on stdout locally,
CloudEvents `dev.cigua.scanner.output.v1` to `K_SINK` in-cluster), not OCSF.
Cigua converts them to OCSF in `adapters/present/ocsf` only, so the OCSF
mapping exists once (ADR-0002) and plugin authors never track OCSF versions.

## Repository layout

See the [README](../README.md#repository-layout). Each top-level folder has a
`README.md` stating its purpose and the phase in which it fills in.
