# Architecture

Thureon is one engine, a set of use cases in `core/app`, driven from every
surface (CLI, CI, admission, runtime guard, workers). Detection is delegated to
out-of-process plugins; Thureon orchestrates, normalizes, decides (OPA/Rego) and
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
| Use cases | `core/app` | `InspectContent`, `ScanArtifact`, `AdmitArtifact`, `RunCampaign`, `DiscoverAssets`, `EvaluatePosture`, `DecideToolCall`, `ScoreRisk`, `TrustSkill`, `RunBench`, `RunScanBench`, `GateBench`, `Normalize` (pre-pass) | `core/domain`, `core/ports` |
| Ports | `core/ports` | `DetectorRunner`, `ExtractorRunner`, `PolicyDecider`, `FindingPublisher`, `AssetStore`, `AttestationSigner`, `ArtifactFetcher`, `TargetAdapter`, `ScorecardStore`, `AdvisorySource`, `AdvisoryStore`, `Clock`, `IDGen` | `core/domain` |
| Interface adapters | `adapters/` | `inbound/` (grpc, http Scan API, cli, extproc, reconcilers), `outbound/` (plugin runtime, opa, knative, otel, cosign, k8s, oci) | ports, app, domain |
| Presenters | `adapters/present/` | OCSF JSON, SARIF, CycloneDX, PolicyReport, CLI table/JSON | domain |
| Drivers | `cmd/` | `thureon`, `thureon-guard`, `thureon-operator`, `thureon-worker` | everything (wiring only) |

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
| Threat intel | `catalog/ai-packages.yaml` (watchlist), OSV via `AdvisorySource`, local `AdvisoryStore` cache, `app.MatchAdvisories` ([ADR-0011](adr/0011-threat-intel-feed.md)) | Posture TH-POS-012/013, `thureon intel`, daily intel workflow, GitHub Action `intel` input |
| Detector quality | Thureon Bench scorecards (`bench/scorecards/`, `ScorecardStore`), gate in Rego (`thureon/bench/decision`) | Plugin index, CI upgrade gate, `detector: auto` (Phase 10), console |
| Dependency allowlist | `hack/maturity-gate/allowlist.txt` | CI gate for go.mod, Helm chart, plugin index |
| Standard versions | `contracts/VERSIONS` | Codegen, presenters, docs |

## Shift-left: the same controls at every stage

| Stage | Surface | Gate |
|---|---|---|
| Code (laptop) | `thureon` CLI, pre-commit, IDE | Pre-commit fails on High+ |
| AI coding assistants | `thureon guard --local`, Thureon MCP server | Block/redact per profile |
| Build (CI) | GitHub Action / Argo `thureon ci` | Fails on profile thresholds |
| Pre-deploy | Red-team smoke campaign on preview env | Risk score must not regress |
| Admission | Generated Kyverno policies | Deny + PolicyReport |
| Runtime | Gateway + guard + Falco + agent policies | Block/redact/alert |
| Feedback | Operator | Runtime findings become red-team regression cases and CI fixtures |

## Container view (C4)

```mermaid
flowchart LR
  subgraph Left[Shift-left]
    CLI[thureon CLI + pre-commit]
    CI[CI action / Argo]
    LG[local guard for AI coding assistants]
  end
  subgraph Core[Thureon core library<br/>clean-arch use cases]
  end
  subgraph Cluster[Kubernetes]
    EG[Envoy Gateway / Istio waypoint]
    GU[thureon-guard<br/>ext_proc + Scan API]
    OPA[OPA]
    OP[thureon-operator]
    WK[thureon-worker<br/>Argo + KEDA]
    KY[Kyverno<br/>generated policies]
    SP[SPIRE]
    FA[Falco]
    BR[Knative Broker]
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
```

## Contracts (Phase 1)

- **Plugin kinds:** `Detector` (inline gRPC, latency-bound), `Scanner` (batch
  container emitting CloudEvents), `TargetAdapter` (red-team connector, gRPC),
  `InventorySource` (discovery job emitting CycloneDX), `Extractor` (gRPC,
  sandboxed: turns images, audio and documents into text once, before
  detection; [ADR-0014](adr/0014-multimodal-extraction.md)).
- **Inline decision:** the guard fans out to detectors in parallel with
  per-detector deadlines; OPA (`data.thureon.runtime.decision`) combines
  detections with the `SecurityProfile` into ALLOW | BLOCK | REDACT | FLAG.
  `failureMode` defaults to closed for tool calls, open for chat. Budget:
  p95 ≤ 50 ms per detector.
- **Events:** CloudEvents with OCSF `data`: `dev.thureon.finding.v1`,
  `dev.thureon.verdict.v1`, `dev.thureon.asset.discovered.v1`,
  `dev.thureon.scan.requested.v1`, `dev.thureon.campaign.completed.v1`,
  `dev.thureon.trust.changed.v1`.
- **CRDs** (`thureon.dev/v1alpha1`): `ThureonPlugin`, `SecurityProfile`,
  `ScanPolicy`, `GatewayPolicy`, `AgentPolicy`, `RedTeamCampaign`, `AIAsset`,
  `SkillTrust`. Posture output is `PolicyReport`.

## Scanner output and OCSF

Scanner plugins emit Thureon *scanner findings* (JSON lines on stdout locally,
CloudEvents `dev.thureon.scanner.output.v1` to `K_SINK` in-cluster), not OCSF.
Thureon converts them to OCSF in `adapters/present/ocsf` only, so the OCSF
mapping exists once (ADR-0002) and plugin authors never track OCSF versions.

## Repository layout

See the [README](../README.md#repository-layout). Each top-level folder has a
`README.md` stating its purpose and the phase in which it fills in.
