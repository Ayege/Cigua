# Changelog

All notable changes are recorded here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Thureon follows [Semantic Versioning](https://semver.org/) from its first release.

## [Unreleased]

### Added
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

### Changed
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
