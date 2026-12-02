# conformance

Plugin conformance kit behind `thureon plugin verify`.

- `fixtures/detections.yaml`: realistic positive/negative samples per detection id. A plugin must flag every positive and no negative for each id it claims.
- `verify/`: checks the descriptor, catalog ids, fixtures, score/span bounds, redaction, robustness (empty and 768 KiB input) and the p95 latency budget (50 ms default).

Phase 1 exit criterion: `go test ./conformance/...` runs the toy detector through the kit; `thureon plugin verify --endpoint host:port` checks any running plugin.
