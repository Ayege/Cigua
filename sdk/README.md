# sdk

- `python/`: `cigua-sdk`, the plugin SDK (Detector base class + `serve`, `run_scanner`, Extractor helpers, and `cigua_sdk.agent` for plan submission). See [python/README.md](python/README.md).
- `go/`: Go plugins use the generated stubs in `contracts/gen/go` directly (see `plugins/toy-detector`).
