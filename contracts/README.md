# contracts

Single source of truth for every wire contract (ADR-0002).

- `proto/`: gRPC/protobuf definitions (`thureon.plugin.v1` Detector, TargetAdapter). Go and Python stubs are generated with buf. Phase 1.
- `ocsf-profile/`: Thureon's OCSF profile and JSON Schemas. Phase 1.
- `VERSIONS`: pinned standard versions. Change only with a migration note.
