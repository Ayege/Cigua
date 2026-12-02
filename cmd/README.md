# cmd

Binaries; wiring only (`wire.go`). Nothing may import `cmd/`.

| Binary | Status |
|---|---|
| `thureon` | CLI: `scan`, `ci`, `keygen`, `sign`, `verify`, `attest scan`, `admit`, `admission render`, `skill`, `catalog`, `policy test`, `plugin verify` |
| `thureon-guard` | ext_proc guard + Scan API. Phase 4 |
| `thureon-operator` | ScanPolicy → Kyverno ImageValidatingPolicy, SkillTrust lifecycle (Phase 3); inventory and campaigns later |
| `thureon-worker` | Batch scans and campaigns. Phases 2, 6 |
