# ADR-0002: Pinned external standards

- Status: Accepted
- Date: 2026-12-01

## Context

Thureon's value depends on interoperating with SIEMs, CI systems, registries and
Kubernetes. Each integration needs a stable wire format.

## Decision

Pin these standards in `contracts/VERSIONS`; code generation, presenters and
docs read versions from there.

| Standard | Use |
|---|---|
| OCSF 1.8 | Finding/verdict schema on the bus and to SIEMs |
| CloudEvents 1.0 | Envelope for every bus message |
| CycloneDX 1.7 ML-BOM (ECMA-424) | AI-BOM and inventory output |
| SARIF 2.1.0 | CI output only (code scanning) |
| OpenSSF model signing (OMS) | Model signatures |
| in-toto attestations / SLSA provenance | Scan, red-team and build attestations |
| OTLP | Telemetry export |
| Envoy `ext_proc` v3 | Runtime guard interface |

OTel GenAI semantic conventions are still Development status: use them for
enrichment only, never as a contract.

The internal model (`core/domain.Finding`) is not OCSF. OCSF mapping lives only
in `adapters/present/ocsf`, so a standard bump touches one adapter.

## Consequences

- Changing a pinned version needs a CHANGELOG migration note, and an ADR if it
  breaks consumers.
- Conformance fixtures must be regenerated on bumps.

## Alternatives considered

- **A custom finding schema on the wire**: every SIEM would need a custom parser.
- **SARIF everywhere**: designed for static analysis, poor fit for runtime verdicts.
