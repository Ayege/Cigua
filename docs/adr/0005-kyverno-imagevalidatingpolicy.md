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

- The e2e suites install the Kyverno and SPIRE charts unpinned. The Kyverno
  version decides which cosign it vendors, and cosign had an advisory on
  2026-12-03 (GHSA-m887) (B176). Planned: pin both, with a floor.

Closed on 2026-12-06:

- **Keyless subjects (B172).** They were rendered as an unanchored
  `subjectRegExp`, so a subject that merely contained the configured one also
  verified. Now `subject` is rendered as Kyverno's exact `subject`, and a new
  `subjectRegExp` field covers several workflows or branches. The renderer
  anchors it as `^(?:<pattern>)$`, so it must match the whole certificate
  subject. Set exactly one of the two. The CRD refuses empty values
  (`minLength: 1`) and both fields or neither (a CEL rule), checked against
  a real API server by `hack/e2e/crd-rules.sh`, which `phase3-admission.sh`
  runs. The renderer refuses the same, plus a pattern that does not compile
  on its own, and the operator reports it on the ScanPolicy (`InvalidSpec`).
  A ScanPolicy that put a pattern in `subject` must move it to
  `subjectRegExp`.
- **Rego admission (B169).** `admission.rego` denies a scan or red-team
  attestation without `passed: true` (`not x == true`), an empty requirement
  list, and any reported problem. `cigua admit` without `--require` now gets
  a DENY that names the flag.
