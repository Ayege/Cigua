# cmd

Binaries; wiring only (`wire.go`). Nothing may import `cmd/`.

| Binary | Status |
|---|---|
| `thureon` | CLI: `scan`, `ci`, `keygen`, `sign`, `verify`, `attest scan`, `admit`, `admission render`, `skill`, `catalog`, `policy test`, `plugin verify`, `coverage`, `agent quarantine|release|grant|containment`, `compliance`, `audit`, `bench guard`, `ui` |
| `thureon-guard` | Envoy ext_proc guard + Scan API + Prometheus metrics; optional credential injection (`-broker`), audit log (`-audit-log`) |
| `thureon-broker` | Credential broker (Phase 17.1–17.3): mTLS `POST /v1/mint`, short-lived audience-bound upstream credentials |
| `thureon-operator` | ScanPolicy → Kyverno ImageValidatingPolicy, SkillTrust lifecycle (Phase 3); inventory and campaigns later |
| `thureon-worker` | Batch scans and campaigns. Phases 2, 6 |
