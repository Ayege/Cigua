# cmd

Binaries; wiring only (`wire.go`). Nothing may import `cmd/`.

| Binary | Status |
|---|---|
| `cigua` | CLI: `scan`, `ci`, `keygen`, `sign`, `verify`, `attest scan`, `admit`, `admission render`, `skill`, `catalog`, `policy test`, `plugin verify`, `coverage`, `agent quarantine|release|grant|containment`, `compliance`, `audit`, `bench guard`, `bench check` (scheduled quality checks), `feedback add|list|review|export` (reviewed regressions, local file or `--api` worker, ADR-0035), `ui` |
| `cigua-guard` | Envoy ext_proc guard + Scan API + Prometheus metrics; ext_proc over mTLS with `-gateway-id` (plaintext only on loopback, a Unix socket, or with `-insecure-extproc-plaintext`, which trusts no peer), `-trust-gateway-headers` (ADR-0042, ADR-0043); optional credential injection (`-broker`), audit log (`-audit-log`), flow-state bounds (`-flow-max-sessions`, `-flow-max-values`), A2A id binding (`-a2a-bind`, `-a2a-max-bindings`, `-a2a-binding-ttl`; ADR-0048) |
| `cigua-broker` | Credential broker (Phase 17.1–17.3): mTLS `POST /v1/mint`, short-lived audience-bound upstream credentials |
| `cigua-operator` | ScanPolicy → Kyverno ImageValidatingPolicy, SkillTrust lifecycle (Phase 3); inventory and campaigns later |
| `cigua-worker` | Batch scans and campaigns. Phases 2, 6 |
