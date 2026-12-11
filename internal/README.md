# internal

Code shared by more than one binary or adapter, kept in one place instead of
copied. Go's `internal/` rule keeps it private to this module. The core may
not import it: `hack/arch-lint` allows `core/` to import only `core/`.

| Package | Purpose | May import |
|---|---|---|
| `wiring` | Shared composition root for `cmd/cigua`, `cmd/cigua-guard`, `cmd/cigua-operator` and `cmd/cigua-worker`: builds the guard, policy, alerts and session keys from configuration | everything except `cmd/` |
| `commalist` | `Split` for comma-separated flag, environment and query values: trims spaces and drops empty entries | standard library only |
| `atomicfile` | `Write` and `Create`/`Replace`: replace a file through a synced temporary file beside it (mode 0600, created directory 0750) and a rename, so a reader or a restart sees the old file or the new one. The file stores (`store`, `feedbackfile`, `intel`, `findingstore`) all use it (B479) | standard library only |
| `drain` | `Drain{Delay, Grace}.Serve`: serves a gRPC server with the health service and stops it, and the HTTP servers beside it, without turning calls into errors: NOT_SERVING and still answering for `Delay`, then calls in flight finish for up to `Grace` before they are cut; `Flags` defines `-drain-delay` and `-grace`. For `cigua-guard` and the cloud-guardrails plugin (B99, B352) | standard library and gRPC |
| `keyfile` | `Trim`: the ASCII white space dropped around a key read from a file (space, tab, LF, VT, FF, CR; other white space is key material), for the guard's session keys and the JetStream flow store's HMAC keys (B483, B512) | standard library only |

Add a helper here only when two or more packages need it and the standard
library has no equivalent (`cmp.Or`, `slices.Contains`, `strings.Cut`). A
package under `internal/` other than `wiring` imports no other package of
this module (the standard library only, and gRPC for `drain`), so any
adapter, presenter or binary can use it without a cycle.
