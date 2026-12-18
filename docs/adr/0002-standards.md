# ADR-0002: Pinned external standards

- Status: Accepted
- Date: 2026-12-01

## Context

Cigua's value depends on interoperating with SIEMs, CI systems, registries and
Kubernetes. Each integration needs a stable wire format.

## Decision

Pin these standards in `contracts/VERSIONS`; code generation, presenters and
docs read versions from there.

| Standard | Use |
|---|---|
| OCSF 1.8 | Finding/verdict schema on the bus and to SIEMs |
| CloudEvents 1.0 | Envelope for every bus message |
| CycloneDX 1.7 ML-BOM (ECMA-424) | AI-BOM and inventory output |
| SARIF 2.1.0 | CI output (code scanning); other tools' logs read in (amendment below) |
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

## Amendment (2026-12-10): SARIF is also read (B282)

[ADR-0020](0020-standards-posture.md) decision 4 prefers SARIF import for
third-party scanners. `cigua import sarif` reads SARIF 2.1.0 logs that other
tools wrote (and Cigua's own) into `domain.Finding`, behind the
`ports.FindingImporter` port, the first Phase 13 importer:

- The reader is `adapters/present/sarif` (`Importer`, beside `Render`), so
  the level and `security-severity` mapping is read where it is written. It
  reads only 2.1.0, at most 128 MiB and 100,000 results a log, and refuses a
  log it cannot read whole rather than reading part of it (T248).
- `app.ImportFindings` maps every result to `CG-EXT-001` (Finding imported
  from another tool), with the tool's rule id in the `rule_id` attribute
  (B617: a log is unsigned, so no id it names is kept; the operator's flag
  `--trust-ids` maps the first catalog id its rule id or tags name, for
  Cigua's own SARIF). The source is always
  `import/sarif/<tool>`, so an imported finding is never taken for one of
  Cigua's own detectors.
- A result that reports no problem is left out: `kind` pass,
  notApplicable or informational, every suppression accepted (one without a
  status is accepted), or `baselineState` absent.

SARIF stays a CI format: the runtime path neither reads nor writes it.
