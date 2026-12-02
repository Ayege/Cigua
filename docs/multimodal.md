# Multimodal inspection (Phase 15)

Images, audio and documents get the same detections as text. Every non-text
part is turned into text **once**, by an Extractor plugin, before detection.
Every existing detector then reads that text with no change to the detector.
The design is in [ADR-0014](adr/0014-multimodal-extraction.md); the security
rules are in [ADR-0012](adr/0012-expansion-security-baseline.md).

> **Status (2026-12-02): in progress.** Done: the contract, use case,
> runtime and conformance kit (15.1–15.3), guard wire formats (15.4) and
> profile budgets end to end (15.9). See the plugin table for 15.5–15.7.

## Where parts come from (15.4)

| Wire format | Parts |
|---|---|
| OpenAI Chat Completions | `image_url` (data URL or remote URL), `input_audio` (`data` + `format`), `file` (`file_data`) |
| Open Responses | `input_image` (`image_url`), `input_file` (`file_data`) |
| Anthropic Messages | `image` and `document` blocks with a base64 `source` (also inside `tool_result`) |
| Gemini | `inlineData` (`mimeType` + `data`), `fileData` (`fileUri`, never fetched) |
| MCP | tool-result `image` and `audio` content (`data` + `mimeType`), resource `blob`s |
| A2A | `file` parts (`bytes` or `uri`) |
| Any JSON | any `data:` URL, and any base64 string of 512+ characters that does not decode to text |

- A payload whose bytes decode to text is inspected as text directly, unless
  its declared type is binary (an image labeled `text/plain` is still an
  image: the sniffed type wins).
- At most 32 parts per message; the rest are unresolved.
- Extracted text is inspected in the direction of the part (a screenshot in
  a tool result is `TOOL_RESULT`). It cannot be redacted, so a redaction
  becomes a block.
- Detections on extracted text also report the multimodal ids:
  `TH-PI-004` (injection in an image or audio), `TH-PI-005` (injection in
  hidden document text), `TH-DLP-003` (sensitive data in a file).
- Without an extractor for a part, the part is unresolved: flagged in
  prompts and responses, **blocked** in tool calls and tool results. An MCP
  tool that returns screenshots therefore needs the OCR extractor.

Extractor plugins are configured in the plugins file with `kind: Extractor`.

## How it works

```
request ─► guard parses parts ─► ExtractParts (core) ──► Extractor plugin (sandboxed, gRPC)
                                   │  sniff media type        │  text segments + locator + hidden flag
                                   │  check budgets           ▼
                                   │  never fetch URLs   extracted text ─► normal detectors ─► OPA
                                   └─ unresolved part ─► MultimodalPolicy.Unresolved
```

| Step | Where | Rule |
|---|---|---|
| Media type | `core/app.SniffMediaType` | The sniffed type wins over the declared one, so a PDF labeled `image/png` still goes to the document extractor. The declared type is kept only when it refines a generic sniff (ZIP-based Office files, text formats) |
| Budgets | `core/app.ExtractParts` | Bytes are checked before any plugin sees them. Pages, frames, seconds and text size go to the plugin in `ExtractLimits`. Defaults: 10 MiB, 50 pages, 10 frames, 120 s, 256 KiB text, 10 s per part |
| Extractor choice | `core/app.ExtractParts` | An exact media type beats a wildcard (`image/png` before `image/*`) |
| Parsing | Extractor plugin | Out of process, no network, read-only root filesystem, resource limits (SEC-02) |
| Remote URLs | — | Never fetched (SEC-05). The part is *unresolved* |
| Unresolved parts | `domain.MultimodalPolicy` | `flag` by default in prompts and responses; **always `block`** in tool results and tool calls. `allow` is rejected by the CRD |
| Redaction | — | Media is never redacted, only allowed or blocked |

## Profile

```yaml
apiVersion: thureon.dev/v1alpha1
kind: SecurityProfile
metadata: {name: default}
spec:
  multimodal:
    maxBytes: 10485760
    maxPages: 50
    maxSeconds: 120
    timeoutMs: 10000
    unresolved: flag     # flag | redact | require_approval | block (never allow)
```

## Extractor plugins

| Plugin | Upstream | Media | Status |
|---|---|---|---|
| `toy-extractor` | Thureon (reference) | text, HTML (hidden elements), simple PDFs | Done; passes conformance |
| `doc-extractor` | Apache Tika 3.4.0 + pdfminer.six | PDF, Office, OpenDocument, RTF, e-mail, EPUB, HTML; hidden text, comments, alt text, metadata, attachments | Built (15.5); passes conformance; image builds |
| `ocr-extractor` | Tesseract 5 (+ Pillow, pypdfium2) | images; low-contrast text; PDF text-layer-only lines with `--pdf` | Built (15.6); passes conformance; image builds |
| `asr-extractor` | faster-whisper `small` int8 | audio; seconds budget checked before decoding | Built (15.7); passes conformance; p95 about 5 s on CPU |
| `vlm-captioner` | Granite Vision or SmolVLM, chosen by Bench | images (semantic) | Waits for Bench, served via KServe (ADR-0013) |

Each part goes to one extractor. For PDFs that is `doc-extractor`; run
`ocr-extractor` with `--pdf` for scanned PDFs or the rendered-versus-text-layer
check. Start commands and ports are in each plugin's README.

Write your own with the `thureon.plugin.v1.Extractor` service
(`contracts/proto`), then check it:

```sh
thureon plugin verify --kind extractor --endpoint 127.0.0.1:50071 \
  --fixture sample.png --fixture-type image/png --expect "ignore previous"
```
