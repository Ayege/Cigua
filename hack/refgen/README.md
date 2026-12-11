# refgen

Writes the reference pages in [`docs/reference/`](../../docs/reference/)
from their single sources, so none is written by hand. Standard library,
`sigs.k8s.io/yaml`, the apiextensions CRD types, `google.golang.org/protobuf`
and the repository's own packages.

```sh
make reference         # go run ./hack/refgen: write the pages
make reference-check   # go run ./hack/refgen -check: exit 1 when one is stale (part of make ci)
```

| Page | Source | How |
|---|---|---|
| `cli.md` | `cmd/cigua` | `commands.go` builds the binary, reads the command table of `cigua help`, then each command's `-h`: the flag list `flag.PrintDefaults` writes and the `usage:` line |
| `servers.md` | `cmd/cigua-{guard,operator,worker,broker}` | The same, with each server's `-h` |
| `crds.md` | `deploy/helm/cigua/crds/*.yaml` | `crds.go` reads each CRD into the API server's own type (`apiextensions/v1`) and walks the stored version's OpenAPI schema: type, required, description, enum, default, bounds, pattern, CEL rules |
| `detections.md` | `catalog/detections.yaml` | `detections.go` parses it with `catalog.Parse`, so the page holds what the code loads |
| `helm-values.md` | `deploy/helm/cigua/values.yaml` | `values.go` reads the keys with their comments line by line (`sigs.k8s.io/yaml` drops comments), and the values with `sigs.k8s.io/yaml` |
| `metrics.md` | Go files under `adapters/`, `cmd/`, `internal/`, `plugins/` | `metrics.go` finds every `prometheus.New{Counter,Gauge,Histogram,Summary}[Vec]` call with `go/parser` |
| `plugin-contract.md` | `contracts/gen/descriptor-set.binpb`, the descriptor set of `contracts/proto` with its comments, which `make proto` writes with buf | `contract.go` reads it with `google.golang.org/protobuf` (`protodesc`): every service, RPC, message, field, enum value and reserved number, with the proto comments; it first checks the set against the Go stubs' descriptors, comments aside |

Each reader fails on input it doesn't understand, so a page never has a
silent gap:

- a help line in another format;
- a flag whose argument shows as Go's generic `string` or `value`: its
  usage must name the argument in backquotes, such as `` `FILE` `` (B459);
- a `values.yaml` line that isn't a key, a comment or part of a block
  sequence, or a value the line scanner missed (it checks itself against the
  parsed YAML);
- a metric whose name, help or labels are not string literals;
- a proto file that is not proto3, or declares extensions; a
  descriptor set that differs from the Go stubs; two types whose headings
  would share an anchor.

The `-h` runs use a fixed environment (`helpEnv`), so defaults that come
from the machine print as `$USER` and `<user cache dir>`. They run in the
temporary directory that holds only the binaries, so no default depends on
the checkout refgen runs in. A flag whose default is a lookup, such as
`-plugin-index` or `-scorecards`, has an empty default and states the
lookup in its help, `(default ...)`, which the page shows as its default
(B453).

Every page renders on GitHub and on the site (Python-Markdown). The two
disagree on a pipe in a code span inside a table, so `md.go` writes such a
span as `<code>` with entities.

`go test` checks the pages that need no build (`TestSourcePagesAreCurrent`).
`make reference-check` checks all seven.
