# ADR-0045: Signed policy bundles

- Status: Proposed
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
