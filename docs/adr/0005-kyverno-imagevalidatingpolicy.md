# ADR-0005: Generate Kyverno ImageValidatingPolicy; attestations need a transparency log

- Status: Accepted
- Date: 2026-12-01

## Context

Phase 3 generates admission policy from `ScanPolicy`. Testing on kind with
Kyverno 1.20.0 (chart 3.10.0) showed:

1. Kyverno 1.20 **no longer accepts** legacy `kyverno.io/v1 ClusterPolicy`
   create/update requests ("removed execution of legacy kyverno.io policy
   types"). Most published image-verification examples use the legacy kind.
2. With the CEL-based `policies.kyverno.io/v1 ImageValidatingPolicy`,
   key-based cosign **signatures** verify offline with
   `ctlog.insecureIgnoreTlog: true`, but cosign **attestations** are rejected
   unless they carry a Rekor bundle: the attestation path ignores that flag
   (`pkg/image/verifiers/ivpol/cosign/verifier.go` at v1.20.0, "cosign bundle
   verification failed"). Sigstore-bundle (OCI referrer) attestations were not
   discovered with registry:2, registry:3 or Zot either.

## Decision

- The operator and `cigua admission render` generate
  `ImageValidatingPolicy` (v1): `verifyImageSignatures`,
  `verifyAttestationSignatures` and `extractPayload(...).passed == true` CEL
  validations, namespace selector, `Deny`/`Audit` actions.
- Production guidance: sign and attest **keyless in CI** (GitHub OIDC →
  Fulcio, entries in Rekor) or with keys plus a Rekor log
  (`ScanPolicy.spec.transparencyLog: true`). Offline key-only attestations
  are not admitted by Kyverno 1.20.
- `cigua admit` (Cigua's own verifier, same Rego admission rule) works
  offline and backs CI pre-checks.

## Consequences

- The kind e2e (`hack/e2e/phase3-admission.sh`) proves denial of unsigned,
  unscanned and failed-scan modelcars. The positive path runs with `TLOG=1`
  once a Rekor-backed signer is configured (pending decision: public Rekor in
  CI vs. self-hosted Rekor).
- Re-test when Kyverno changes the attestation path; drop this limitation then.

## Alternatives considered

- **A Cigua admission webhook**: duplicates Kyverno (a Graduated project)
  and violates the "mature tools only" principle.
- **Uploading test signatures to public Rekor** from local runs: publishes
  data externally; not done without the maintainer's approval.

## Known gaps (2026-12-04 hardening review)

Found by the [hardening review](../sessions/2026-12-04-hardening-review.md):

- Keyless identities are rendered as `subjectRegExp` with the configured
  subject as the pattern. That is an unanchored match, so a subject that
  merely contains the configured one also verifies (B172). Planned: render
  the exact `subject`, and add a separate field for wildcards.
- The e2e suites install the Kyverno and SPIRE charts unpinned. The Kyverno
  version decides which cosign it vendors, and cosign had an advisory on
  2026-12-03 (GHSA-m887) (B176). Planned: pin both, with a floor.
- The Rego admission rule admits a scan attestation that has no `passed`
  field, and ignores reported problems and an empty requirement list (B169).
  The generated Kyverno policy does not have this gap.
