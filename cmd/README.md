# cmd

Binaries; wiring only (`wire.go`). Nothing may import `cmd/`. Every command
and flag is listed in the generated [CLI](../docs/reference/cli.md) and
[server flags](../docs/reference/servers.md) references (`make reference`):
write flag usage strings for readers, and put an argument name in backquotes
only when you mean it as one (`` `DIR` ``), as `flag.PrintDefaults` shows it.

| Binary | Status |
|---|---|
| `cigua` | CLI: `scan`, `ci`, `keygen`, `sign`, `verify`, `attest scan`, `admit`, `admission render`, `skill`, `catalog`, `policy test` (with rule coverage, `--coverage` per file and `--threshold`), `policy sign` and `policy verify` (signed policy directories, ADR-0045; `scan`/`ci --policy-dir` need `--policy-key` or `--allow-unsigned-policy`), `plugin verify`, `coverage`, `agent quarantine|release|grant|containment`, `compliance`, `audit`, `bench guard`, `bench check` (scheduled quality checks), `feedback add|list|review|export` (reviewed regressions, local file or `--api` worker, ADR-0035), `ui` |
| `cigua-guard` | Envoy ext_proc guard + Scan API + Prometheus metrics; ext_proc over mTLS with `-gateway-id` (plaintext only on loopback, a Unix socket, or with `-insecure-extproc-plaintext`, which trusts no peer), `-trust-gateway-headers` (ADR-0042, ADR-0043); optional credential injection (`-broker`), audit log (`-audit-log`), flow-state bounds (`-flow-max-sessions`, `-flow-max-values`), task plan TTL and bounds (`-plan-ttl`, `-plan-max`, `-plan-max-per-agent`; B79), the request limit (`-max-request-bytes`, 32 MiB as received and decoded; also `cigua guard --local --max-request-bytes`; B317), A2A id binding (`-a2a-bind`, `-a2a-max-bindings`, `-a2a-binding-ttl`; ADR-0048), signed policy directories (`-policy-dir`, `-policy-key`, `-allow-unsigned-policy`; reloaded with the last good bundle kept, `/readyz` details; ADR-0045), encrypted reasoning binding (`-reasoning-bind`, `-reasoning-max-items`, `-reasoning-ttl`; `CG-AG-009`, ADR-0049); logs a warning for each deprecated field its config sets, at start and on reload (B307) |
| `cigua-broker` | Credential broker (Phase 17.1–17.3): mTLS `POST /v1/mint`, short-lived audience-bound upstream credentials |
| `cigua-operator` | ScanPolicy → Kyverno ImageValidatingPolicy, SkillTrust lifecycle (Phase 3); signed policy bundles: renders `--policy-bundle` (a ConfigMap) into `--policy-bundle-render` (default `cigua-guard-policy`) only when it verifies with `--policy-key` and compiles, with a `PolicyBundleRefused` or `PolicyBundleRendered` event (ADR-0045); renders the guard config, with a `DeprecatedField` Warning event on an AgentPolicy that sets the deprecated `spec.profile` (B307); inventory and posture PolicyReports, with the coverage gaps and weak settings of the policy objects rated from `--plugins` (the guards' plugins file), `--plugin-index` and `--scorecards` (ADR-0018 amendment, B308); RedTeamCampaigns |
| `cigua-worker` | Batch scans and campaigns. Phases 2, 6 |
