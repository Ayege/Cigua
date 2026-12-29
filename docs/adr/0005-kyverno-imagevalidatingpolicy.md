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

- The kind e2e (`hack/e2e/phase3-admission.sh`) proves denial of unsigned
  and unscanned modelcars. A failed-scan modelcar is denied as well, but
  without `TLOG=1` for its attestation's missing Rekor entry, not for the
  failed result in it. The positive path runs with `TLOG=1`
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

## Amendment (2026-12-09): a ScanPolicy without Kyverno

The operator set up its watch on `ImageValidatingPolicy` whether or not
Kyverno was installed. In controller-runtime v0.25.3 a watch on a kind that
the API server does not serve never syncs: the source retries every 10
seconds, and after the cache sync timeout (2 minutes by default) the
controller fails to start and the manager stops. So on a cluster without
Kyverno the operator exited 2 minutes after each start, Kubernetes
restarted it with a growing back-off (up to 5 minutes), and quarantine
labels, guard config and policy bundles were reconciled only in between
(B359, reproduced by `TestOperatorRunsWithoutTheOptionalCRDs`; the fix ran
on kind on 2026-12-28, `hack/e2e/operator-optional.sh`).

Decision:
- Kyverno stays optional for the operator. A missing admission controller
  must not take down the other controls. The watch on the generated
  policies (it puts back one that is edited or deleted) is not set up when
  the operator starts. A reconcile adds it to the running controller once
  the API server serves the kind, whether Kyverno was there at start or
  came later, so no restart is needed (B358). Until then the operator logs
  once that the kind is not served. A watch added this way is not waited
  for at start, so it cannot stop the manager either. The campaigns' watch
  on Argo Workflows uses the same helper (`optionalWatch` in
  `adapters/inbound/k8s`, [ADR-0051](0051-campaign-images-and-namespaces.md)
  amendment).
- Kyverno is not optional for the policy. Without it nothing enforces a
  ScanPolicy, so the ScanPolicy is never `Ready`: it reports
  `Ready=False`, reason `KyvernoNotInstalled`, message "not enforced", and
  `status.generatedPolicy` is empty. The operator still renders the spec
  first, so a spec error is reported as `InvalidSpec` with or without
  Kyverno. It retries every minute and renders the policy once Kyverno is
  installed, without a restart.
- The same holds when Kyverno is removed after a policy was rendered. The
  RESTMapper still maps the kind, so the API server answers the create with
  NotFound, which for a cluster-scoped kind means the kind is not served.
  The ScanPolicy then drops `Rendered` and reports `KyvernoNotInstalled`.

Why not fail instead: refusing to start without Kyverno, or crashing as
before, would stop quarantine and policy-bundle reconciliation, which are
security controls too. Rendering with no condition would let someone
believe that admission is enforced when it is not. The condition is the
single place that says whether a ScanPolicy is in effect (T230, T231).

Residual: `Ready=True` means the operator wrote the `ImageValidatingPolicy`,
not that Kyverno's admission webhook is running or that its failure policy
is `Fail`; check Kyverno's own health for that. (Narrowed by the amendment
of 2026-12-10 below.)

## Amendment (2026-12-10): the CI pre-check admitted nothing (B395)

`cigua admit` denied every artifact, even when each required attestation
verified and passed, and printed no reason. `AdmitArtifact` built its
`problems` and `attestations` lists as nil Go slices. The OPA library
converts its input through JSON, so a nil slice reaches Rego as `null`, and
`count(null)` is undefined: `allowed` kept its default, `false`. The
decision failed closed, but the offline pre-check this ADR relies on could
never pass. The Rego unit tests and the rule contract test wrote `[]`
themselves, so none of them saw the input the use case sent.

Decision:
- `AdmitArtifact` sends empty lists, never nil ones. The `PolicyDecider`
  port says that a nil slice reaches Rego as `null`. The other use cases
  already sent empty lists (`make`, `stringsToAny`, the tool-call `list`).
- `admission.rego` reads a missing or `null` `required` or `problems` as
  an empty list. Any other value is kept, so a list of the wrong type still
  denies: a `required` that is not a list requires nothing, which denies
  with the "no attestation is required" reason, and a `problems` that is not
  a list denies with "problems is not a list". Before, a `null` or string
  `required` skipped the requirement check and admitted the artifact
  whenever no problem was reported. No Go caller sends one, because
  `stringsToAny` never returns nil.
- Two tests run the real bundle with the real signer.
  `TestAdmitThroughTheBundle` (OPA adapter) admits an artifact whose
  attestations verify and checks each deny reason. `TestAttestThenAdmit`
  (CLI) runs `cigua attest scan`, then `cigua admit`.

## Amendment (2026-12-10): Ready follows Kyverno's own readiness

A rendered policy is not an enforced one: Kyverno may not have loaded it yet,
or may report it not ready (B384). The ScanPolicy's `Ready` condition now
copies the readiness Kyverno reports for the generated
`ImageValidatingPolicy`:

- Kyverno 1.20 sets no `Ready` condition on its policies. It reports
  `status.conditionStatus`, the status its policy types share: `ready`
  (a boolean), `message`, and `conditions` (the e2e suite waits on
  `.status.conditionStatus.ready`; the fields are in the Kyverno CRD, checked
  against v1.20.0, the version chart 3.10.0 installs: the same in every served
  version and in the namespaced kind; the test fixture
  `adapters/inbound/k8s/testdata/kyverno-1.20.0-imagevalidatingpolicy-status.yaml`
  names the CRD file and its checksum).
- `ready: true`: `Ready=True`, reason `KyvernoReady`.
- Anything else, including a policy just created that Kyverno has not
  looked at yet: `Ready=False`, reason `KyvernoNotReady`, message "not
  enforced yet" with Kyverno's `message` and the messages of the conditions
  that do not hold. `status.generatedPolicy` names the policy, which exists.
  The operator watches the generated policy, so Kyverno's status change
  reconciles the ScanPolicy at once; it also checks again every minute.
- The reasons replace `Rendered`. Automation that waited for
  `Ready=True` keeps working and now waits for Kyverno too; automation that
  matched the reason `Rendered` must match `KyvernoReady`.
- The operator's policy review counts a ScanPolicy as a deterministic
  control (`CG-SC-003`) only when it is `Ready` (ADR-0018 amendment,
  B308).

Residual: Kyverno's readiness is what its controllers last wrote. An
admission controller that goes down after the policy was reported ready
is not seen here, though the rendered `failurePolicy: Fail` then denies the
pods the policy matches instead of admitting them; the operator puts back
a `failurePolicy` someone edits.

## Amendment (2026-12-11): a policy the ScanPolicy does not control

The operator updated any `ImageValidatingPolicy` named `cigua-<name>` and
set the ScanPolicy as its controller (B537). Anyone allowed to create a
ScanPolicy could so replace a Kyverno policy of that name they could not
write, and deleting the ScanPolicy then had it garbage-collected (T8).

- The operator now writes only a policy the ScanPolicy controls: an owner
  reference with `controller: true` and the ScanPolicy's UID, the same
  check the campaign reconciler makes for its Argo objects
  (`metav1.IsControlledBy` in `adapters/inbound/k8s`, threat T8).
- Any other policy of that name is left as it is. The ScanPolicy reports
  `Ready=False`, reason `NameConflict`, names no generated policy and is
  checked again every minute, so it renders its own once the name is free.
- Policies an earlier operator rendered always carried the controller
  reference, so an upgrade adopts nothing and refuses nothing it made. A
  ScanPolicy deleted and created again under the same name has a new UID:
  it reports `NameConflict` until garbage collection removes the old
  policy.
