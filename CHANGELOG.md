# Changelog

All notable changes are recorded here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Thureon follows [Semantic Versioning](https://semver.org/) from its first release.

## [Unreleased]

### Added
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
