# Generated references

These pages list every command, flag, field, detection id, chart value and
metric. Nobody writes them by hand. [`hack/refgen`](../../hack/refgen/)
generates each one from the single source the code itself uses, so a page
can't drift from the code.

| Page | What it lists | Generated from |
|---|---|---|
| [CLI](cli.md) | Every `cigua` command, its usage line and its flags | The `cigua` binary: `cigua help` and `cigua <command> -h` |
| [Server flags](servers.md) | The flags of `cigua-guard`, `cigua-operator`, `cigua-worker` and `cigua-broker` | Each server binary's `-h` |
| [Custom resources](crds.md) | Every field of every `cigua.dev` kind, with its type and validation | The CRDs in [`deploy/helm/cigua/crds`](../../deploy/helm/cigua/crds/), which `make crds` writes from [`api/`](../../api/) |
| [Detection catalog](detections.md) | Every detection id: severity, directions, OCSF class, OWASP and MITRE ATLAS mappings | [`catalog/detections.yaml`](../../catalog/detections.yaml) |
| [Helm values](helm-values.md) | Every chart value, with its default and description | [`deploy/helm/cigua/values.yaml`](../../deploy/helm/cigua/values.yaml) and its comments |
| [Metrics](metrics.md) | Every Prometheus metric: type, labels and description | The `prometheus.New*` calls in the Go code |

For how each part works, read the reference docs, such as the
[runtime guard](../runtime-guard.md) or [operations](../operations.md).
These pages only list what exists.

## Keep them current

Change the source, then regenerate:

```sh
make reference         # go run ./hack/refgen: write every page
make reference-check   # go run ./hack/refgen -check: exit 1 when a page is stale
```

`make ci` runs `make reference-check`, so CI fails when a change to a flag,
a CRD, the catalog, `values.yaml` or a metric leaves a page stale.
`make generate` also runs `make reference`.

To improve a description, edit its source:

- the flag's usage string, in `cmd/`;
- the Go doc comment on the API type, in `api/` (then `make crds`);
- the comment above the key in `values.yaml`;
- the `Help` text of the metric.

Some flag defaults depend on the machine. The pages show those as
placeholders: `$USER` for your user name, and `<user cache dir>` for the
operating system's cache directory.

Not generated yet: the plugin contract (`contracts/proto`), which is
documented in the proto comments and in
[Write a detector plugin](../guides/10-write-a-detector-plugin.md).
