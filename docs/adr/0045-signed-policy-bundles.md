# ADR-0045: Signed policy bundles

- Status: Accepted (2026-12-07). Implemented with keys; keyless signing is a
  follow-up (see Implementation)
- Date: 2026-12-04

## Context

SEC-10 says policy changes go only through signed bundles and that unsigned
bundles are rejected. T5 lists "bundle embedded in signed binaries" as the
mitigation for a tampered policy. The embedded bundle is covered by the
binary's signature. A policy directory (`--policy-dir`), a config directory
or a ConfigMap bundle is not: `adapters/outbound/opa` reads and compiles it
with no signature or digest check, and the package has no signing code
(B170, session record S-REGO-3).

OPA supports bundle signing, but it is opt-in. Cigua already verifies DSSE
envelopes for attestations (`adapters/outbound/attest`).

## Decision

1. **A policy directory is a DSSE envelope.** `cigua policy sign <dir>`
   writes `bundle.dsse` over a manifest of file digests. It is keyless
   (Sigstore) in CI, or uses a key for air-gapped installs.
2. **`opa.New` verifies before compiling.** The trusted identity (issuer and
   exact subject) or the public key comes from the chart or a flag. Any file
   missing from the manifest, or with a different digest, stops the load. On
   reload, the last good snapshot is kept, as today.
3. **Unsigned bundles run only with `--allow-unsigned-policy`.** The flag
   shows as a coverage gap (ADR-0018) and in `/readyz` details. The embedded
   bundle needs no flag.
4. **The operator renders signed bundles only.** A ConfigMap bundle without
   a valid envelope is refused with an event, and the guard keeps its last
   good bundle.

## Consequences

- Policy changes need a signing step in CI. Local development uses the flag.
- T5 and SEC-10 become true for every bundle source, with a verification
  test.
- One more key or identity to rotate. operations.md gets a runbook entry.

## Alternatives considered

- **OPA's own bundle signing (JWT over `.signatures.json`).** It is
  standard, but it would add a second signature format next to DSSE, and
  Cigua's loader does not use OPA's bundle server.
- **Rely on Kubernetes RBAC for ConfigMaps.** That covers who may write the
  ConfigMap, but not a policy directory on disk, a GitOps pipeline compromise
  or a hub pushing to spokes (T125).

## Implementation (2026-12-07)

The maintainer accepted the ADR on 2026-12-07, and it closes B170 for key
signing. Keyless signing is not built yet (see the last subsection).

### Format

- `cigua policy sign DIR --key policy.key` writes `DIR/bundle.dsse`. The
  file is a DSSE envelope with payload type `application/vnd.in-toto+json`,
  signed with ECDSA P-256 (the keys `cigua keygen` writes). DSSE signs
  `PAE(type, body) = "DSSEv1" + SP + LEN(type) + SP + type + SP + LEN(body)
  + SP + body` (DSSE protocol, version 1.0.2, 2024-05-10,
  github.com/secure-systems-lab/dsse/blob/master/protocol.md, read
  2026-12-07).
- The payload is an in-toto Statement v1 (`_type`
  `https://in-toto.io/Statement/v1`; in-toto attestation framework v1.0,
  released 2023-03-22, github.com/in-toto/attestation/spec/v1, read
  2026-12-07). It has one subject and predicate type
  `https://cigua.dev/attestation/policy-bundle/v1`:
  - `files`: `[{name, digest: {sha256}}]` for every file in the directory
    except `bundle.dsse`, as slash-separated relative names in name order;
  - `signed_at`: RFC 3339, UTC.
- The subject digest is the SHA-256 of the `name\0hex\n` lines in name
  order, the layout Cigua's model signatures use. The subject name (the
  directory's base name) is informational: a ConfigMap mounted under another
  name still verifies.
- Verification is strict. The statement must have the policy-bundle
  predicate type, one subject, unique clean relative names, no entry for
  `bundle.dsse`, and `signed_at`. A model signature or a compliance
  attestation from the same key is refused.

### Loading (`adapters/outbound/attest`, `adapters/outbound/opa`)

- `attest.ReadPolicyDir` reads the directory once, through `os.Root`, with
  a 32 MiB cap. A symlink is followed only when it stays inside the
  directory and names a regular file. Entries starting with `..` are skipped,
  because a ConfigMap volume keeps its files under `..<timestamp>/`, behind
  a `..data` link: "The visible files in this volume are symlinks to files
  in the writer's data directory" (kubernetes `pkg/volume/util/atomic_writer.go`,
  master, read 2026-12-07).
- `attest.VerifyPolicyDir` verifies the envelope, then compares the
  manifest with the files read. The error names every missing, extra and
  changed file.
- `opa.Load` compiles the same bytes it verified. DSSE asks for this:
  "Implementations MUST ensure that the same SERIALIZED_BODY that is
  verified is the same sent to the application layer" (protocol 1.0.2, as
  above). Nothing is read again from disk between the check and the
  compile.
- `opa.New` loads only the embedded bundle and needs no flag. Each
  directory comes back as an `opa.Bundle`: signed, signer, signed_at,
  digest, file count, or the reason it runs unsigned. A refusal is an
  `opa.BundleError` with one of these reasons: `read`, `unsigned`,
  `signature`, `contents`, `rollback`.
- `--allow-unsigned-policy` loads a directory only when it has no
  `bundle.dsse`, or when no key is configured. With a key configured, an
  envelope that does not verify still stops the load.

### Guard, CLI, operator, chart

- **Guard** (`cmd/cigua-guard`): `-policy-dir` (repeatable), `-policy-key`
  (repeatable; one file may hold several PEM keys), and
  `-allow-unsigned-policy`.
  - At start, a directory that does not verify stops the guard.
  - The reload loop also watches the policy directories.
  - A refused reload keeps the last good decider. It is logged and counted
    in `cigua_policy_bundle_rejected_total{reason}`, and it shows in
    `GET /readyz` under `policy.last_rejected`. The same contents are not
    retried until they change.
  - `/readyz` always answers 200. A failed reload is the same on every
    replica, so failing readiness would stop all traffic while the last
    good bundle still decides.
- **Rollback**: a reload refuses a bundle whose `signed_at` is earlier
  than that of the bundle in effect.
- **Coverage gap**: each directory running unsigned is `CG-POS-027`
  (posture, high; ADR-0018). It is published as a posture finding, counted
  in `cigua_policy_bundles_unsigned`, and listed in `/readyz` under
  `coverage_gaps`. `cigua scan`/`ci` print it as a warning.
- **CLI**:
  - `cigua policy verify DIR --key policy.pub` checks the signature and
    compiles the rules.
  - `cigua scan`/`ci --policy-dir` take `--policy-key` and
    `--allow-unsigned-policy`.
  - The GitHub Action has the inputs `policy-key` and
    `allow-unsigned-policy`.
  - `cigua policy test` does not need a signature, because it runs before
    signing.
- **Operator** (`adapters/inbound/k8s/policybundle.go`): it watches the
  `--policy-bundle` ConfigMap and renders it into `--policy-bundle-render`
  (default `cigua-guard-policy`) only when both checks pass:
  - the guard's own check: signature, files and compile;
  - the rollback check against the `bundle.dsse` it rendered before, which
    counts only when that envelope itself verifies.

  A refused bundle gets a Warning event `PolicyBundleRefused` on the source
  ConfigMap, and the rendered ConfigMap stays as it was. A rendered bundle
  gets a Normal event `PolicyBundleRendered`. If someone edits the rendered
  ConfigMap directly, it is rendered again from the source.
- **Chart**: `guard.policyBundle.{configMap, publicKey, allowUnsigned}`.
  - `allowUnsigned` is off by default.
  - A `configMap` without `publicKey` fails the install unless
    `allowUnsigned` is set. When it is set, the install notes warn.
  - The guard mounts `cigua-guard-policy` as a required volume, so a guard
    never starts without the bundle it was configured for.
  - A pod annotation carries the key's SHA-256, so a key change rolls the
    guard and the operator.
- **Tests**:
  - `adapters/outbound/attest/policy_test.go` (a changed byte, a missing
    file, an extra file, a wrong key, no trusted key, no envelope, a
    tampered payload, a model signature in place of the bundle, a replayed
    older envelope, bad manifest entries, the ConfigMap layout, symlink
    escapes, key files for rotation);
  - `adapters/outbound/opa/bundle_test.go`;
  - `adapters/inbound/k8s/policybundle_test.go`;
  - `internal/wiring/policy_test.go`;
  - `cmd/cigua/policy_test.go`;
  - `hack/chart-policy-bundle-test.sh`;
  - `hack/docs/guides/02-scan-in-ci.sh` (guide 02 signs its rules, and a
    tampered rule stops the scan).

### Key rotation

The trust value may hold the old and the new public key. The steps:

1. Add the new key and upgrade.
2. Sign with the new key and update the ConfigMap.
3. Once `PolicyBundleRendered` shows the new bundle, remove the old key and
   upgrade again.

Removing a key also retires every bundle it signed, including an old one
replayed into a restarted guard. The runbook entries are in
[operations](../operations.md#key-rotation) and
[a policy bundle is refused](../operations.md#a-policy-bundle-is-refused).

### Residual gaps

- Rollback state lives in the guard's memory and in the rendered
  ConfigMap. A guard that starts with an older signed directory on disk (no
  operator) loads it. Rotating the key is the control for this. A persisted
  high-water mark would need state the guard does not keep today. (Closed by
  the second amendment: `-policy-state`.)
- Anyone who can write `cigua-guard-policy` can put back an older bundle
  that is still validly signed. The operator renders the source again on
  its next reconcile, and the guard refuses the older bundle while it runs,
  but a guard that restarts in between loads it. RBAC on that ConfigMap
  and key rotation cover this.

### Keyless signing: follow-up

The maturity gate is not the blocker. `github.com/sigstore/` is Tier F in
`hack/maturity-gate/allowlist.txt`, and sigstore-go v1.3.0 (2026-07-30,
`go 1.25.8`) builds within Cigua's `go 1.26.0` module. v1.4.1 (2026-11-22)
would need `go 1.27.0` (both from proxy.golang.org `.info` and `.mod`, read
2026-12-07). Three things are not decided yet:

1. **Where the guard gets the Sigstore trusted root.** Verifying a keyless
   signature needs the Fulcio CA, the Rekor keys and the timestamp keys
   (sigstore-go lists "TUF support for fetching trusted root certificates
   and log keys"; github.com/sigstore/sigstore-go, read 2026-12-07). There
   are two options:
   - fetch them over TUF at start, which needs egress from every guard and
     operator pod to the Sigstore CDN;
   - ship a `trusted_root.json` in a ConfigMap, which someone must refresh
     whenever Sigstore rotates its keys.

   This ADR does not choose.
2. **What the guard binary would carry.** A verify-only use of sigstore-go
   links 32 modules Cigua does not have today into the guard, which sits on
   the request path. They include rekor, rekor-tiles, timestamp-authority,
   certificate-transparency-go, go-tuf/v2, in-toto-golang,
   go-containerregistry and nine go-openapi modules (measured 2026-12-07
   with `go list -deps`). The gate checks direct requires only, so none of
   them would be reviewed.
3. **How keyless signing works.** It needs an OIDC token, a Fulcio
   certificate and a Rekor entry, so it cannot run offline. The identity to
   pin is an issuer plus an exact subject, as cosign's
   `--certificate-identity` and `--certificate-oidc-issuer` do
   (docs.sigstore.dev/cosign/verifying/verify, read 2026-12-07).

`attest.EnvelopeVerifier` is the extension point. A Sigstore verifier would
return the same statement and a `keyless <issuer> <subject>` signer.
Nothing else in the format, the loader or the operator changes.

## Amendment (2026-12-07)

Policy bundles stay key-only (B231). OPA signs bundles with keys only, and
sigstore-go v1.4.1 needs Go 1.27 while Cigua is on 1.26. If keyless signing
is wanted later, follow Flux: the trusted root is replaceable configuration,
because Flux does not detect trusted-root rotation. `attest.EnvelopeVerifier`
remains the extension point. Nothing is built for this.

## Amendment 2 (2026-12-10): persisted rollback marks (B232)

The guard keeps the newest `signed_at` it has loaded for each policy
directory in `-policy-state FILE` (`CIGUA_POLICY_STATE`), so the rollback
check of a reload also runs at start.

- The file is JSON, `{"signed_at": {"<dir>": "<RFC 3339>"}}`, written
  atomically (`store.PolicyMarks`). The guard reads it before the first
  load, passes the marks as `opa.Options.Previous`, and raises a mark each
  time a signed directory loads, at start and on reload. A directory signed
  before its mark is refused with reason `rollback`, which stops a start as
  any other refusal does. One set of marks serves the reload and the start,
  so a mark also survives a directory that ran unsigned in between.
- Fail closed: a state file that cannot be read or written at start stops
  the guard. A failed write on reload keeps the newer bundle (it verified)
  and the mark in memory, and logs a warning.
- Without `-policy-state` the marks live in memory, and the guard logs a
  warning at start for each signed directory.
- The chart sets `-policy-state` on an `emptyDir` whenever
  `guard.policyBundle.configMap` is set, so a restarted guard container
  refuses an older bundle put back into `cigua-guard-policy`. A new pod has
  no mark; there the operator's check of what it rendered, RBAC on that
  ConfigMap and key rotation remain the controls.
- The file must not be writable by whoever writes the bundles; on one host
  that means a different directory and owner. Someone who can write both
  can delete the mark, and rotation is the control for that case.
- To go back to older rules, sign them again: the new envelope carries the
  current time. A mark set by a signer clock in the future is cleared by
  deleting the file while the guard is stopped (runbook).
- Test: `TestGuardRestartRefusesOlderPolicy` (restart on an older bundle,
  a mark raised by a reload and by a start, a corrupt state file, no state
  file); `hack/chart-policy-bundle-test.sh`.

Considered: keeping the mark in the shared state backends (Kubernetes or
JetStream, ADR-0027 and ADR-0041). It would cover a new pod too, but the
guard can run with neither, and the operator already holds a mark for the
chart's only bundle source. Not built; the file is the guard's own state.

## Amendment 3 (2026-12-10): keyless plan, not built (B231)

Checked again on 2026-12-10: policy bundles stay key-only, as decided on
2026-12-07 (D6). Building keyless now would mean either sigstore-go v1.4.1,
whose `go.mod` says `go 1.27.0` while Cigua's says `go 1.26.0` (raising it
drops Go 1.26 builds, a compatibility decision under ADR-0038), or v1.3.0,
an older release, and in both cases the 32 modules measured on 2026-12-07,
which the maturity gate does not review, linked into the guard on the
request path. Neither needs a
live Fulcio or Rekor to test: sigstore-go's `pkg/testing/ca`
`VirtualSigstore` is an in-memory Fulcio, Rekor and timestamp authority
(read in the v1.3.0 module source, 2026-12-10). The plan, in order:

1. The maturity gate reviews the guard binary's transitive modules
   (`go list -deps ./cmd/cigua-guard`), not only direct requires, so the
   modules sigstore-go brings are reviewed before it lands. Built
   2026-12-17 (B481, ADR-0001 amendment): `linked` allowlist lines.
2. Raise the go line to 1.27 under ADR-0038 and require the sigstore-go
   release current then.
3. `adapters/outbound/attest/sigstore`: an `attest.EnvelopeVerifier` that
   verifies a Sigstore bundle (`bundle.sigstore.json` beside
   `bundle.dsse`) against a pinned `trusted_root.json` and an exact
   identity (`verify.WithCertificateIdentity`, issuer and subject, no
   regular expression), requires a transparency-log entry, and returns the
   same in-toto statement with signer `keyless <issuer> <subject>`.
   `signed_at` stays the rollback time and must not be after the log's
   integrated time.
4. The trusted root is configuration, as in Flux: `guard.policyBundle.keyless`
   names a ConfigMap with `trusted_root.json` and the identities. The guard
   and the operator read it at start and on change; nothing fetches TUF
   metadata, so no pod needs egress to the Sigstore CDN, and refreshing the
   file when Sigstore rotates its keys is an operator task in the runbook.
5. Tests: a VirtualSigstore fixture signs a bundle; a wrong identity, a
   certificate from another CA, a missing log entry, a `signed_at` after
   the integrated time and a tampered statement are refused; key-only
   bundles still load.


## Amendment 4 (2026-12-17): the rollback marks are shared (B480)

`-policy-state` is per pod, so a new pod had no mark and loaded an older
signed bundle until the key was rotated.

- `ports.PolicyMarkStore` (`Marks`, `Raise`) keeps the marks. A mark is only
  raised: `Raise` to a time that is not later changes nothing and returns the
  mark that holds, so an older bundle written to the directory, or a store
  that answers with less, cannot lower it. The pod's file (`store.PolicyMarks`),
  the Kubernetes store and the JetStream store implement it, and one contract
  (`flowstoretest.PolicyMarks`) runs on each.
- With `-state=kubernetes` the marks are keys of the ConfigMap
  `cigua-policy-marks` (`kubestate`), raised by an update on its
  resourceVersion. The chart creates it (kept on uninstall) and gives the
  guard's Role `get` and `update` on that name only; a missing ConfigMap
  stops the guard rather than reading as no marks. With
  `-flow-store=jetstream` they are records of the `<bucket>-policy` bucket
  (no TTL, `DiscardNew`), sealed with the deployment's HMAC key: a record
  without the key is `ErrTampered`, a record that is gone or older than this
  replica saw it is `ErrStateLost` (ADR-0041 amendment 3), and an older record
  put back is read as lost. The guard reads the file and every shared store
  and keeps the latest mark of any.
- Fail closed. At start, marks that cannot be read, or a mark that cannot be
  written for a bundle that loads, stop the guard. On reload, marks that
  cannot be read refuse the reload (`cigua_policy_bundle_rejected_total{reason="state"}`),
  the bundle in effect stays, and the next reload tries again. A mark that
  could not be written after a verified, newer bundle loaded is written again
  at the next reload. A running pod counts the marks of the others at each
  reload, so a bundle older than any pod's is refused everywhere.
- Two pods at once. A pod raises the mark before it puts a bundle in effect,
  and the store answers with the newest mark; when another pod raised it
  after this one read the marks, the bundle is refused as a rollback, at
  start and on reload. At each reload of changed contents a pod first writes
  the marks it holds back to the stores, so a store that lost them (the
  ConfigMap deleted and created again) has them again before an older
  bundle written with it is decided.
- Residual: someone who can update the ConfigMap, or write the bucket with
  the HMAC key, can lower a mark. Someone who can delete the ConfigMap or the
  JetStream record leaves a pod that starts before a running pod's next
  reload with no mark: a missing ConfigMap stops the guards, but
  `helm upgrade` (or anyone who may create ConfigMaps there) creates it
  again empty, and a replica that saw a JetStream record refuses, while a new
  one reads none. Deny the guard delete and purge on the bucket, and keep
  update, delete and create rights on ConfigMaps in the guard's namespace to
  the guards and the release. Rotation of the signing key remains the control
  for a signing key that leaked. Tests: `TestGuardSharedPolicyMarks`,
  `TestGuardPolicyMarksRaisedMeanwhile`,
  `TestPolicyMarksContract`, `TestPolicyMarksFailClosed`,
  `TestPolicyMarksKeyRotation`, `hack/chart-policy-bundle-test.sh`.

## Amendment 5 (2026-12-18): the policy facts leave `/readyz` (B625)

`/readyz` needs no key, so it no longer shows the directories, their files,
the signer, digest and signing time, `allow_unsigned`, the last refused
reload or the coverage gaps: it answers `ready`, or `not_ready` with a
reason code (`draining`). The same facts, without the directory paths and
the refusal's error text, are on `GET /v1/status` for query and approver
keys ([ADR-0074](0074-guard-deployment-status.md)); `policy.last_rejected`
gives the reason code and the time. CG-POS-027 is read there (a bundle with
`signed: false`), in `cigua_policy_bundles_unsigned` and as a posture
finding. `/readyz` still answers 200 after a refused reload.
