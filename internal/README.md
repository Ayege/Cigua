# internal

Code shared by more than one binary or adapter, kept in one place instead of
copied. Go's `internal/` rule keeps it private to this module. The core may
not import it: `hack/arch-lint` allows `core/` to import only `core/`.

| Package | Purpose | May import |
|---|---|---|
| `wiring` | Shared composition root for `cmd/cigua`, `cmd/cigua-guard`, `cmd/cigua-operator` and `cmd/cigua-worker`: builds the guard, policy, alerts and session keys from configuration; marks each plugin with the plugin index's admission (`pluginrt.MarkAdmission`, ADR-0079); walks the plugins file through the index once (`CoverageFiles.Detectors`) for `cigua coverage`, the operator's review, the console and compliance evidence | everything except `cmd/` |
| `httpjson` | `Write`: the JSON reply of an HTTP API (`application/json`, the status, the value with HTML characters escaped and a newline). The Scan API, the console's `/api/v1/` and the broker use it | standard library only |
| `commalist` | `Split` for comma-separated flag, environment and query values: trims spaces and drops empty entries | standard library only |
| `atomicfile` | `Write` and `Create`/`Replace`: replace a file through a synced temporary file beside it (mode 0600, created directory 0750) and a rename, so a reader or a restart sees the old file or the new one. The file stores (`store`, `feedbackfile`, `intel`, `findingstore`) all use it (B479) | standard library only |
| `keyfile` | `Trim`: the ASCII white space dropped around a key read from a file (space, tab, LF, VT, FF, CR; other white space is key material), for the guard's session keys and the JetStream flow store's HMAC keys (B483, B512) | standard library only |

Add a helper here only when two or more packages need it and the standard
library has no equivalent (`cmp.Or`, `slices.Contains`, `strings.Cut`). A
package under `internal/` other than `wiring` imports no other package of
this module (the standard library only), so any
adapter, presenter or binary can use it without a cycle. `hack/arch-lint`
and depguard (`internal-stdlib-only`) reject anything else
([ADR-0003](../docs/adr/0003-clean-architecture.md), amendment of 2026-12-28).
The gRPC shutdown drain is not here: it is `sdk/go/pluginserve` (`Drain`,
B555), which a plugin in its own module can import.
