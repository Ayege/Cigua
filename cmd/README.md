# cmd

Binaries; wiring only (`wire.go`). Nothing may import `cmd/`.

| Binary | Status |
|---|---|
| `thureon` | CLI: `version`, `catalog`, `policy test`, `plugin verify` (Phase 1); scanning in Phase 2 |
| `thureon-guard` | ext_proc guard + Scan API. Phase 4 |
| `thureon-operator` | CRD reconcilers, Kyverno generation. Phase 3 |
| `thureon-worker` | Batch scans and campaigns. Phases 2, 6 |
