# Changelog

All notable changes are recorded here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Thureon follows [Semantic Versioning](https://semver.org/) from its first release.

## [Unreleased]

### Added
- Threat intel (Phase 12, ADR-0011): `thureon intel sync|list` refreshes an
  offline cache of OSV advisories (GHSA, PYSEC, npm, OpenSSF
  malicious-packages) for the AI package watchlist
  (`catalog/ai-packages.yaml`) and every package an MCP server config
  launches. Posture reports TH-POS-012 (known-vulnerable, with the upgrade
  target) and TH-POS-013 (known-malicious). New `AdvisorySource` and
  `AdvisoryStore` ports, OSV adapter (`adapters/outbound/intel`), file cache,
  `package` asset kind (CycloneDX `library`), version matching in core.
  Daily `intel` workflow (new advisories and Bench dataset drift as an issue),
  `fetch-datasets.sh --check`, Dependabot for the wrapped detectors and
  scanners (pins moved to `requirements.txt` files; picklescan now pinned),
  and an opt-in `intel` input on the scan action.
- Expansion plan, Phases 15–22 (`docs/expansion-plan.md`): multimodal, RAG
  and data security, agent credentials and containment, AI detection and
  response, workforce and shadow AI, compliance, privacy, fleet control plane.
  Roadmap and feature map rows added as Proposed/Planned. Structured per
  phase (work packages, contracts, threats, security gates, tests, exit),
  with an open-source component register (license, governance, tier) and a
  binding strict security baseline SEC-01…SEC-20 (ADR-0012); planned threats
  T100–T127 added to the threat model.
- README redesigned for enterprise evaluators with real product visuals
  (`docs/assets/`, recorded with vhs from `hack/demo`); `CONTRIBUTING.md`
  restored (it was referenced but never created in Phase 0).
- Phase 9 (in progress), Thureon Bench (ADR-0009): `RunBench` and `GateBench`
  use cases, `ScorecardStore` port + file adapter, Rego gate
  `thureon/bench/decision` (9 tests), seed suite (conformance fixtures plus
  hard negatives, multilingual and indirect injection), deterministic
  robustness mutations, `thureon bench run|gate|import|list`, scorecards for
  coraza-crs and ml-detectors, baseline report with 9 findings, CI job
  (`make coverage`, `make fuzz`, `make bench-gate`). `DetectorRef` now carries
  the plugin version from Describe.
- Go fuzz tests (guard request/response for every wire format and SSE,
  DSSE/in-toto decoders, agent-config scanner); about 14M executions, no crashes.
  Go benchmarks for the guard hot path.
- Obfuscation normalization pre-pass (ADR-0010) in `InspectContent` and
  Bench: zero-width, fullwidth, mixed-script homoglyphs, leetspeak, spaced
  letters, base64. `bench run --raw` measures bare plugins.
- Scanner benchmarks: `RunScanBench`, `thureon bench scan`, generated scanner
  corpus (35 artifacts incl. hard negatives and pickle bypasses),
  `hack/bench/fetch-datasets.sh` (3 public suites at pinned revisions,
  `bench import --all-positive`), Bench warm-up, CI gate for the built-in
  scanners (`hack/bench/ci-gate.sh`), after-fixes report.
- Tests: plugin runtime contract tests incl. scanner sandbox flags (coverage
  28% → 87%), domain value tests; coverage measured with `-coverpkg`, floors
  86% core / 65% adapters.
- Maturity plan (`docs/maturity-plan.md`) and roadmap Phases 9–14: Thureon
  Bench, Bench-driven scanner completion, vendor integrations, continuous
  learning, Tier D ecosystem adapters, v1.0 GA hardening.
- Phase 1 (in progress): domain model (Finding, Verdict, Profile, Asset,
  TrustDecision, AgentPolicy, Probe, RiskScore), ports and in-memory fakes.
- Use cases: InspectContent, ScanArtifact, DecideToolCall, AdmitArtifact,
  TrustSkill, ScoreRisk, RunCampaign, RegressionProbe, DiscoverAssets,
  EvaluatePosture, with table-driven tests.
- Rego bundle (`policies/rego`): runtime decision, CI gate + custom rules hook,
  agent tool-call/A2A authorization, admission, red-team gate, posture; 35 unit tests.
- Detection catalog (`catalog/detections.yaml`, 38 ids) mapped to OWASP LLM
  2025, OWASP Agentic, MITRE ATLAS and OCSF classes.
- OPA adapter (`adapters/outbound/opa`) implementing PolicyDecider and Rego tests.
- Plugin contract `thureon.plugin.v1` (Detector, TargetAdapter) with buf config
  and generated Go stubs; `make proto`, `make policy-test`.
- ADR-0004: AAIF projects (tier L) and Go 1.26 toolchain baseline.

- Presenters: OCSF 1.8 (Detection/Vulnerability/Compliance Finding) wrapped in
  CloudEvents 1.0, SARIF 2.1.0, terminal tables.
- Plugin runtime (`adapters/outbound/pluginrt`): gRPC DetectorRunner and
  TargetAdapter clients; plugins file mirroring the ThureonPlugin CRD.
- CRD types `thureon.dev/v1alpha1` (ThureonPlugin, SecurityProfile, ScanPolicy,
  GatewayPolicy, AgentPolicy, RedTeamCampaign, AIAsset, SkillTrust) with
  generated deepcopy and CRD manifests; converters to the domain.
- Conformance kit (`conformance/`) and `thureon plugin verify`; toy detectors in
  Go and Python pass it (Phase 1 exit criterion).
- Python SDK `thureon-sdk` (Detector base class + `serve`, `run_scanner`).
- CLI framework; commands `version`, `catalog`, `policy test`, `plugin verify`.

- Phase 2 shift-left: `thureon scan` and `thureon ci` (table, JSON/OCSF,
  SARIF, GitHub step summary; fail-closed gate), interspersed CLI flags.
- Scanner runtime: plugins as local commands or sandboxed containers
  (`--network none --read-only --cap-drop ALL`); scanner output schema.
- Reference scanners: `agent-config` (MCP configs, MCP tool poisoning, Agent
  Skills, AGENTS.md/CLAUDE.md, system prompts, secrets) and `pickle`
  (stdlib opcode walker, PyTorch zip); upstream wrappers for ModelScan 0.8.8
  and picklescan, verified against real output, with Dockerfiles.
- `plugins/index.yaml` with license, steward and OpenSSF Scorecard per plugin.
- GitHub Action `actions/scan`, pre-commit hooks, self-test workflow, example
  profiles, vulnerable and clean fixture repos.

- Phase 3 supply chain: `thureon keygen|sign|verify` (OpenSSF model-signing
  layout, DSSE, ECDSA P-256), `attest scan` (signed in-toto scan attestations
  or predicates for cosign; verified interoperable with cosign v3.1.6),
  `admit` (offline verification + Rego admission), `admission render`.
- Kyverno generator targeting `ImageValidatingPolicy` (Kyverno 1.20, CEL).
- `thureon-operator` (controller-runtime): ScanPolicy → ImageValidatingPolicy
  (owned, status conditions) and SkillTrust lifecycle reconcilers.
- `thureon skill evaluate|revoke|list` with a file trust store.
- kind e2e `hack/e2e/phase3-admission.sh` (registry, Kyverno, cosign, operator).
- ADR-0005.

- Phase 4 runtime guard: Envoy ext_proc v3 server, Scan API, local guard
  proxy (`thureon guard --local`), `thureon-guard` binary; protocol parsers for
  OpenAI chat, Open Responses, Anthropic Messages, MCP and A2A, SSE streams;
  span redaction into JSON; protocol-correct block replies; token budgets;
  Prometheus verdict/detection/latency/token/cost metrics.
- Detector plugins: `coraza-detector` (OWASP Coraza + CRS, own Go module) and
  `ml-detectors` (Presidio + transformers models), both pass conformance.
- Envoy Gateway v1.10 manifests (ext_proc, JWT identity, rate limit,
  failover) validated against CRDs; standalone Envoy config; mock LLM.
- e2e `hack/e2e/phase4-guard.sh`; ADR-0006; docs/runtime-guard.md.

- Phase 5 agent security: human-approval workflow (use case, Scan API
  `/v1/approvals`, `thureon approvals`), TH-AG-002/003 signals, `thureon mcp`
  (MCP server on the official Go SDK), operator GuardConfig reconciler +
  guard hot reload (atomic snapshots, last-good config kept), SPIRE
  ClusterSPIFFEID manifests (validated), identity header option.
- Mock MCP server; e2e `hack/e2e/phase5-agents.sh`; docs/agent-security.md.

- Phase 6 red teaming: attack library (25 probes, per-run canaries, multi-turn,
  encoding, multilingual, agentic, multi-agent), target adapters (OpenAI,
  Open Responses, Anthropic, HTTP template), `thureon redteam
  probes|profile|run|render`, baselines and gates, red-team attestations,
  regression-probe feedback loop (`--retain-blocked-prompts`), operator
  RedTeamCampaign → Argo CronWorkflow + status from reports, garak 0.17.1
  scanner plugin (verified), `actions/redteam`, e2e `phase6-redteam.sh`.
- Endpoint targets for scanners (`thureon scan --kind endpoint URL`).

- Phase 7 inventory & posture: Kubernetes, filesystem, OTLP traffic and
  Cloud Custodian inventory sources; posture rules TH-POS-010/011;
  `thureon inventory|posture|bom`; CycloneDX 1.7 AI-BOM (schema-validated);
  PolicyReports; operator inventory loop (AIAssets + PolicyReports); Falco AI
  rules (validated); Custodian AWS policies (validated); OBI collector config;
  ADR-0007; e2e `phase7-posture.sh`.

- Phase 8 console & ship: `thureon-worker` (CloudEvents scan/scanner-output
  receiver), CloudEvents/OCSF findings publisher (guard + worker via K_SINK),
  Dockerfiles (distroless core, worker with reference scanners, Coraza),
  Helm chart (operator RBAC generated from markers, guard, worker, Coraza,
  NetworkPolicies, default profile, PrometheusRule, KEDA), Backstage plugin,
  Grafana dashboard, goreleaser + release workflow (cosign keyless, SLSA
  provenance, SBOMs), Scorecard workflow, CLOMonitor/OWNERS/ADOPTERS,
  security self-assessment, Sandbox draft, ADR-0008, nightly e2e workflow,
  `hack/e2e/phase8-helm.sh`.

- Built-in detectors (expansion plan, Phase 10 additions): `TH-EXF-001`
  (markdown image, link and `<img>` URLs that carry data to a host outside
  `SecurityProfile.spec.allowedRenderDomains`), `TH-CODE-002` (installs of
  known-malicious packages from the threat-intel cache) and `TH-CODE-003`
  (typosquats of AI-watchlist packages), in `pip`/`uv`/`poetry`/`npm`/`npx`/...
  commands in replies and shell tool calls. New `--intel-dir` flag for
  `thureon-guard` and `thureon guard --local`; new `allowedRenderDomains`
  field on the SecurityProfile CRD. The mock LLM gained `#exfil`,
  `#slopsquat` and `#gzip`; `hack/e2e/phase4-guard.sh` has 5 new checks (16/16).
- ADR-0013 (KServe as optional serving for heavy ML plugins) and ADR-0014
  (multimodal `Extractor` contract; Tika, Tesseract and faster-whisper
  admitted). Expansion plan §6 decisions resolved.
### Fixed
- The filesystem inventory ignored VS Code MCP configs (`servers` and
  `mcp.servers`), the same gap fixed in the agent-config scanner (S2).
- coraza-crs 0.2.0: safe parameterized SQL statements no longer flagged
  (statement mode); the plugin passes its conformance kit again.
- Pickle scanner: code-executing callables under safe-listed packages
  (`numpy.testing…runstring`) and stdlib modules that run code (`cProfile`,
  `timeit`, `pip`, …) are critical.
- agent-config scanner: VS Code `{"mcp": {"servers": …}}` servers were never
  inspected; quoted attack phrases in skills and delimited placeholders on
  surrounding lines are no longer false positives.
- ml-detectors 0.2.0: one lock per model instead of a global lock (p95 under
  concurrency −20%; 1.2 s → 205 ms on long inputs).
- Guard starts when detectors are not yet reachable (background Describe;
  unready detectors fail per failure mode) instead of crash-looping.
- Coraza image built with `no_fs_access` for read-only root filesystems.
- Helm chart no longer creates the operator-owned guard ConfigMap.
- Coraza plugin flattens JSON into arguments (CRS 932370/932380 fired on raw JSON).
- Injection classifier runs only on natural-language tool arguments.
- Core redaction masks detector spans itself instead of blocking when a
  detector supplies spans but no redacted text.
- Scans where no scanner applies now fail closed (an unscanned artifact is not clean).
- Use cases queried Rego rules that did not exist (`thureon/ci/gate` etc.); all
  rules are now `<package>/decision`, guarded by a contract test.

### Security
- Closed a guard bypass (threat T100): `Content-Encoding` request and response
  bodies were inspected as opaque bytes while the upstream decompressed them.
  The guard now decodes gzip and deflate (8 MiB, 100:1 ratio, no stacked
  encodings) before inspection and blocks anything it cannot decode (415, 413
  or 400). Standalone Envoy decodes gzip and brotli with the `decompressor`
  filter before `ext_proc`, and the guard strips `Accept-Encoding` upstream.
  This covers ext_proc, the Scan API and the local guard.

### Changed
- golangci-lint v2 (depguard + gosec), GitHub Actions pinned by commit SHA,
  Python SDK CI job, `make generate` drift check.
- go.mod: Go 1.26.0 minimum, toolchain go1.27.4 (current dependencies require it).
- Maturity gate accepts tier L (AAIF) entries.

### Phase 0
- Phase 0 foundations: repository layout, Go module, empty clean-architecture
  core (`core/domain`, `core/ports`, `core/app`).
- `hack/arch-lint` and golangci-lint `depguard` rules enforcing the dependency
  rule (ADR-0003).
- `hack/maturity-gate` and its allowlist enforcing the dependency maturity
  policy (ADR-0001).
- Pinned standards in `contracts/VERSIONS` (ADR-0002).
- `thureon version` CLI stub.
- CI workflow, Dependabot, PR template with the per-change checklist.
- Docs: architecture, feature map, roadmap, threat model, ADRs 0001–0003.
- Governance files: LICENSE (Apache-2.0), CONTRIBUTING, SECURITY,
  CODE_OF_CONDUCT, GOVERNANCE, MAINTAINERS.
