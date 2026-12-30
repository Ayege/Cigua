# contracts

Single source of truth for every wire contract (ADR-0002).

- `proto/`: gRPC/protobuf definitions (`cigua.plugin.v1` Detector, TargetAdapter, Extractor ([ADR-0014](../docs/adr/0014-multimodal-extraction.md)); additive changes only, checked by `buf breaking`). Go and Python stubs are generated with buf. A `Span` is a pair of UTF-8 byte offsets into `DetectRequest.content`, `[start, end)` ([ADR-0046](../docs/adr/0046-plugin-output-is-untrusted.md)). Coverage (ADR-0046 decision 4): `DetectResponse.checked_ids` lists the declared ids a plugin evaluated (empty: all of them) and `DetectResponse.uninspected` the content it skipped (byte spans, none meaning all, and a reason); a plugin sends them only when `DetectRequest.reads_coverage` is set, and fails the call otherwise, because an older caller would read the reply as complete. On a response `DetectRequest.query` carries the question it answers, the request's last user message (at most its first 8 KiB); `grounding_context` carries at most 64 KiB. `PluginDescriptor.max_input_bytes` declares a detector's input budget (B226). Phase 1.
- `ocsf-profile/`: Cigua's OCSF profile and JSON Schemas. Phase 1.
- `VERSIONS`: pinned standard versions. Change only with a migration note.


Generated code lives in `gen/go/` (committed; regenerate with `make proto`). `make proto` also writes `gen/descriptor-set.binpb`, the descriptor set with the proto comments, from which `hack/refgen` generates the [plugin contract reference](../docs/reference/plugin-contract.md). Python stubs for the SDK are generated in Phase 1.
