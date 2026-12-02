# ADR-0021: Compliance evidence as OSCAL, never a conformity claim

- Status: Accepted
- Date: 2026-12-02

## Context

Phase 20 ([expansion plan](../expansion-plan.md#phase-20-governance-risk-and-compliance-size-m))
turns what Thureon already produces (detections, Bench scorecards, red-team
reports, AI-BOMs, posture) into evidence that auditors and risk teams can
use. Two risks shape the design:

- **T121, misleading claims.** Thureon cannot certify anything. A report
  that says "compliant" would be wrong and a legal risk (expansion plan §6,
  decision 6).
- **T120, audit tampering.** "Who allowed what" records are only evidence if
  nobody, including whoever runs Thureon, can rewrite them unnoticed.

Auditors' tooling reads NIST OSCAL. ADR-0002 pins Thureon's other output
standards.

## Decision

1. **One control catalog.** `catalog/controls.yaml` lists frameworks and
   controls (OWASP LLM Top 10 2025, OWASP Agentic Top 10, MITRE ATLAS, NIST
   AI RMF, NIST AI 600-1, ISO/IEC 42001 Annex A, EU AI Act, a SOC 2 subset).
   Controls derive their detection ids from tags and categories in
   `catalog/detections.yaml` (`match`), so a new detection id is mapped
   without editing the control file. A drift test fails the build when any
   detection id maps to no control.
2. **Three statuses only:** `evidence` (every required item is present and
   passing), `gap` (each missing or failing item is named) and
   `not-applicable` (no registered AI system is in a risk tier the control
   applies to, with the reason). Without a register, a tier-scoped control is
   a gap ("applicability unknown"), never silently not applicable. Every
   report carries a disclaimer. Tests fail if "compliant" appears in any
   output.
3. **Evidence holds ids, counts and digests, never content** (SEC-09). Each
   item records its source file and SHA-256.
4. **OSCAL 1.1.3 assessment-results** is the machine format. The NIST JSON
   schema is vendored in `contracts/oscal/` with its digest pinned, and
   validated in process (a stdlib draft-07 validator, so the CLI refuses to
   write an invalid document) and independently in CI (Python
   `jsonschema`). Mapping: `evidence` → finding with objective state
   `satisfied`, reason `pass`; `gap` → `not-satisfied`, reason `fail`, gaps
   in the description; `not-applicable` → `exclude-controls` plus an
   observation with the reason. Every finding carries a `thureon-status`
   property, and the document carries the disclaimer, because OSCAL has no
   "evidence found, not assessed" state: `satisfied` here means "Thureon
   found the evidence", not an assessor's conclusion.
5. **Signed bundles.** `thureon compliance report --key` signs the OSCAL file
   as an in-toto statement (DSSE, predicate
   `https://thureon.dev/attestation/compliance/v1`) with the existing
   attestation signer. `thureon compliance verify` checks the signature, the
   digest and the schema.
6. **AI system register** lives on `AIAsset.spec.register` (owner, purpose,
   EU AI Act risk tier, data categories, approval, controls). The operator
   keeps it across inventory runs. Posture rule `TH-POS-017` reports an
   incomplete entry, an expired approval, a prohibited system, or a control
   the tier requires.
7. **Audit log** (`AuditStore` port, `AuditTrail` use case): an append-only
   SHA-256 hash chain plus signed checkpoints over the chain head. Adapters:
   a local file store and a WORM object-store store behind a small
   `ObjectStore` interface.

## Consequences

- Reports are reproducible from files already produced by CI and the
  cluster, and an auditor can check every digest.
- Gaps are explicit, so a first report usually shows many of them. That is
  the intent.
- Control titles paraphrase the frameworks; the framework text is
  authoritative. Mappings need periodic review as frameworks change (the
  ATLAS and OWASP Agentic lists moved during 2025–2026).
- Truncating the end of a file-based audit log after the last checkpoint is
  only detectable with a WORM store or an externally kept checkpoint
  (residual risk, documented in compliance.md).
- No object-store SDK is on the maturity-gate allowlist. The WORM store is
  complete against the `ObjectStore` interface; a concrete S3 Object Lock
  binding (standard library HTTP with SigV4) is an open item.

## Alternatives considered

- **compliance-trestle as the OSCAL layer.** Rejected for now: a Python
  dependency in a Go core path, and Thureon only writes one document type.
  It remains a good tool for users who post-process the output.
- **A "compliant/non-compliant" status like commercial dashboards.**
  Rejected (T121).
- **Fetching the OSCAL schema at test time.** Rejected: tests must be
  offline and the schema must be pinned.
- **Rekor anchoring of audit checkpoints by default.** Deferred: optional,
  needs network access; the signed checkpoint is the default.
