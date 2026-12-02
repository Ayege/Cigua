# plugins

Reference plugins, each built as its own signed, digest-pinned image.

| Plugin | Kind | Notes |
|---|---|---|
| `toy-detector/` | Detector (Go) | Regex toy for the conformance kit; not a real detector |
| `toy-detector-py/` | Detector (Python SDK) | Same behavior, shows the SDK |

`index.yaml` lists approved plugins (checked by `hack/maturity-gate`). Every plugin must pass the Tier C bar in ADR-0001 and `thureon plugin verify`.
