# conformance

Plugin conformance kit behind `cigua plugin verify`.

- `fixtures/detections.yaml`: realistic positive/negative samples per detection id. A plugin must flag every positive and no negative for each id it claims.
- `verify/`: checks the descriptor, catalog ids, fixtures, score/span bounds, span units (`span.utf8.<id>`: a positive sample sent again after non-ASCII text must move each span by that text's UTF-8 bytes, ADR-0046), redaction, robustness (empty and 768 KiB input) and the p95 latency budget (50 ms default).

- `fixtures/media.go`: generated media fixtures (PDF, HTML with hidden text) for Extractor plugins.
- `verify/extractor.go`: Extractor checks: descriptor and media types, fixtures, `max_text_bytes` and `max_bytes` enforcement, garbage and empty input (no hang, still alive afterwards) and latency (a warning only, 2 s default). Run it with `cigua plugin verify --kind extractor --endpoint host:port [--fixture f --fixture-type t --expect text]`.

Phase 1 exit criterion: `go test ./conformance/...` runs the toy detector through the kit; `cigua plugin verify --endpoint host:port` checks any running plugin.
