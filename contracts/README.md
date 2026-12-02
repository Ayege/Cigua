# contracts

Single source of truth for every wire contract (ADR-0002).

- `proto/`: gRPC/protobuf definitions (`thureon.plugin.v1` Detector, TargetAdapter, Extractor ([ADR-0014](../docs/adr/0014-multimodal-extraction.md)); additive changes only, checked by `buf breaking`). Go and Python stubs are generated with buf. Phase 1.
- `ocsf-profile/`: Thureon's OCSF profile and JSON Schemas. Phase 1.
- `VERSIONS`: pinned standard versions. Change only with a migration note.


Generated code lives in `gen/go/` (committed; regenerate with `make proto`). Python stubs for the SDK are generated in Phase 1.
