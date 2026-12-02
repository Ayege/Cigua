# Thureon security self-assessment

Format: CNCF TAG Security self-assessment. Status: draft for the CNCF Sandbox
application (2026-12-01).

## Metadata

| | |
|---|---|
| Software | Thureon (repository: to be published, see open decisions) |
| Security provider | Yes: AI security platform |
| Languages | Go (core, guard, operator, worker, CLI), Python (plugin SDK and detector plugins), TypeScript (Backstage plugin) |
| SBOM | Generated per release (goreleaser + buildx SBOM attestations) |
| Security contacts | GitHub private vulnerability reporting (SECURITY.md) |

## Overview

Thureon secures LLM applications and AI agents across shift-left (CLI, CI,
pre-commit), supply chain (signing, attestations, Kyverno admission), runtime
(Envoy ext_proc guard, Scan API), agent security (identity, tool-call policy,
approvals), red teaming and AI posture (inventory, PolicyReports, AI-BOM).

### Actors

CLI (developer/CI), thureon-guard (inline, stateless), thureon-operator
(cluster controller), thureon-worker (event-driven scans), detector/scanner
plugins (out of process), OPA (embedded), Kyverno, Envoy/Envoy Gateway, SPIRE.

### Actions

Inspect content → plugins return detections → OPA decides → guard enforces
(allow/redact/block/approval) → findings published as OCSF CloudEvents.

### Goals

- Enforce consistent policy on every surface from one engine and profile.
- Fail closed for agent tool calls; never forward unredactable content when
  redaction was required.
- Keep plugins isolated from the core and from the network.

### Non-goals

Writing ML detectors (delegated to plugins); host intrusion prevention;
protecting compromised Kubernetes control planes.

## Self-assessment use

This is the project's own assessment; it does not replace a third-party audit.

## Security functions and features

| Critical | Function |
|---|---|
| Policy engine | Embedded OPA with a tested Rego bundle; decision ids for audit |
| Failure modes | Per direction; tool calls closed by default |
| Plugin isolation | gRPC contract, conformance kit, digest-pinned images, NetworkPolicy, sandboxed scanners |
| Supply chain | Cosign/OMS signing, in-toto attestations, Kyverno ImageValidatingPolicy |
| Identity | SPIFFE/SPIRE; JWT identity via gateway |

| Security relevant | Function |
|---|---|
| Redaction | Span masking inside JSON; evidence never echoes sensitive data |
| Approvals | Single-use, exact-argument human approvals |
| Hot reload | Atomic config snapshots; last good config kept on error |

## Project compliance

No formal compliance claims. Mappings: OWASP Top 10 for LLM 2025, OWASP
Agentic Top 10, MITRE ATLAS (catalog), OCSF 1.8 (findings).

## Secure development practices

- Development pipeline: SHA-pinned GitHub Actions, golangci-lint (gosec,
  depguard), maturity gate on dependencies, Rego unit tests, conformance kit,
  e2e suites on kind, Dependabot, DCO sign-off.
- Release: cosign keyless signatures, SLSA build provenance, SBOMs, OpenSSF
  Scorecard workflow.
- Communication: GitHub issues and security advisories.

## Security issue resolution

Private vulnerability reporting; acknowledgement within 3 working days;
coordinated disclosure; GitHub Security Advisories and CVEs.

## Appendix: known issues

See the residual risks in [threat-model.md](threat-model.md) and the open
items in the [session record](sessions/2026-12-01.md#missing-items-and-decisions).
