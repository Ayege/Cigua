# Multimodal inspection (Phase 15)

Images, audio and documents get the same detections as text. Every non-text
part is turned into text **once**, by an Extractor plugin, before detection.
Every existing detector then reads that text with no change to the detector.
The design is in [ADR-0014](adr/0014-multimodal-extraction.md); the security
rules are in [ADR-0012](adr/0012-expansion-security-baseline.md).

Tutorial: [Inspect images, documents and audio](guides/13-inspect-images-documents-and-audio.md)
runs the whole path locally with the toy extractor.

> **Status: mostly done** ([roadmap](roadmap.md), Phase 15). Done: the
> contract, use case, runtime and conformance kit (15.1–15.3), guard wire
> formats (15.4), the document, OCR and speech extractor plugins (15.5–15.7,
> [below](#extractor-plugins)), profile budgets end to end (15.9) and the
> multimodal Bench generator (15.11). Open: the VLM captioner (15.8) and
> C2PA (15.10).

## Where parts come from (15.4)

| Wire format | Parts |
|---|---|
| OpenAI Chat Completions | `image_url` (data URL or remote URL), `input_audio` (`data` + `format`), `file` (`file_data`) |
| Open Responses | `input_image` (`image_url`), `input_file` (`file_data`) |
| Anthropic Messages | `image` and `document` blocks with a base64 `source` (also inside `tool_result`) |
| Gemini | `inlineData` (`mimeType` + `data`), `fileData` (`fileUri`, never fetched) |
| Bedrock Converse | `image`, `document`, `video` and `audio` blocks (`format` + `source.bytes`; `source.s3Location` is never fetched); binary payloads of event-stream frames in replies |
| MCP | tool-result `image` and `audio` content (`data` + `mimeType`), resource `blob`s |
| A2A | `file` parts (`bytes` or `uri`) |
| Any JSON | any `data:` URL, and any base64 string of 512+ characters that does not decode to text or decodes to HTML (B400) |
| Uploads (not JSON) | each binary file of a `multipart/form-data` body, and a raw binary body (`application/octet-stream`, an image) on a route the guard reads as text ([runtime-guard.md](runtime-guard.md), B150) |

- A payload whose bytes decode to text is inspected as text directly,
  whatever type it declares (what counts as text:
  [runtime-guard.md](runtime-guard.md#protocols), B360). Under a binary
  type (an SVG, an ASCII PDF), or in a binary format the sniffer knows, it
  is also a part for the extractor, as an upload is (B62). Binary bytes
  labeled `text/plain` are still an image: the sniffed type wins.
- HTML is both too (B400): a payload declared `text/html` or
  `application/xhtml+xml`, or whose bytes sniff as HTML with no declared
  type, a binary one or `text/plain` (a file that starts with
  `<!doctype html>`, `<html>`, `<!--` and the like, also after white space
  or a byte order mark), is inspected as text and is a part for the
  extractor, so an element a style hides is found and CG-PI-005 can fire.
  Another text type (`text/markdown`, `text/csv`), JSON or XML keeps its
  declared type and stays text only, as does HTML after leading text: the
  sniffer reads only how the bytes start. When no extractor serves HTML,
  the part is reported and passes if the guard read all of its markup
  ([below](#html-without-an-extractor)).
  HTML in a plain JSON string is text only: it is not a file.
- The `uri` of MCP resource contents (`{uri, mimeType, blob}` or `text`)
  names the content beside it and is not a remote reference; a `uri` with
  no content is.
- An upload (not JSON) whose bytes are neither text nor a binary format
  the sniffer knows, and are not declared as one, is inspected as text as
  well as a part: a lenient reader reads the text in it (B360). A declared
  PNG, JPEG, GIF, WebP or BMP whose bytes are not one is no declaration:
  such bytes are inspected as text too, and go to the extractors as
  `application/octet-stream` (`SniffMediaType`, B435).
- A typed string that does not decode, or a short one (under 512
  characters) that decodes to no format a content sniffer knows, is
  inspected as written too: valid base64 is not proof of a payload (B62).
  A real image, however small, is not.
- At most 32 parts per message; the rest are unresolved.
- Extracted text is inspected in the direction of the part (a screenshot in
  a tool result is `TOOL_RESULT`). It cannot be redacted, so a redaction
  becomes a block.
- A part's text as written (when its bytes are text) and the extractor's
  text are inspected together, with every part of the same kind,
  direction and role, so an instruction both show is one detection, one
  finding and one count (B413, B468, ADR-0014 amendment). Both are the
  attachment's text: untrusted (ADR-0016).
- Detections on the text of a part also report the multimodal ids:
  `CG-PI-004` (injection in an image or audio), `CG-PI-005` (injection in
  hidden document text: a detection with a span in text the extractor
  marked hidden, or with no span in a content that holds hidden text),
  `CG-DLP-003` (sensitive data in a file).
- Without an extractor for a part, the part is unresolved: flagged in
  prompts and responses, **blocked** in tool calls and tool results, HTML
  excepted ([below](#html-without-an-extractor)). An MCP tool that returns
  screenshots therefore needs the OCR extractor.

Extractor plugins are configured in the plugins file with `kind: Extractor`.

## HTML without an extractor

The chart ships every extractor disabled, so a default install has none for
HTML. Its text can be read without one, so an HTML part (an MCP resource
`blob`, a base64 mail body in `structuredContent`, and the same part in any
other format and direction above) is not refused for that alone (B648,
[ADR-0015 amendment](adr/0015-inspect-by-default.md#amendment-2026-12-28-html-that-no-extractor-serves-b648)):

- **What the detectors get** is the whole decoded markup as one text: tags,
  attributes, comments, scripts and the text of hidden elements. An
  instruction or a secret there is found as in any text; nothing can be
  redacted in a file, so a redaction blocks.
- **What is reported:** `CG-PI-006` (low), "not inspected for hidden
  elements: no extractor configured; its text was inspected as raw markup".
  The message is flagged and passes.
- **What refuses it instead:** `spec.multimodal.unresolved` set to anything
  stricter than `flag` blocks such a part in tool calls and results (in
  prompts and replies the action applies as set, to every unresolved part).
  A rule for `CG-PI-006` with an action stricter than `flag` blocks it in
  tool calls and results and changes nothing else: prompts, replies and other
  files keep following `unresolved`. The strict example profile has that rule
  (`{id: CG-PI-006, action: block}`). A disabled rule drops the finding, not
  the flag.

It stays unresolved, so blocked in a tool result, when the guard cannot say
that it read what a reader reads. The reason names the cause:

- a `data:` URL that does not decode (a base64 field that does not is no part:
  it is inspected as written, as before), a part over `maxBytes`, more than
  32 parts;
- a charset the guard does not decode. It decodes UTF-8, UTF-16 and UTF-32
  (marked by a byte order mark; without one, UTF-16 HTML does not sniff as
  HTML), Windows-1252 and ISO-8859-1 or -15. Other charsets that keep ASCII
  as it is (Windows-1251, GBK, Shift_JIS, ...) pass only when all bytes are
  ASCII. UTF-7, ISO-2022, HZ and unknown names are refused. Every declaration
  counts: the media type, the XML declaration and each `<meta>` tag, so a
  tag that differs from the header must be readable too. With no
  declaration the bytes must be valid UTF-8;
- NUL characters, or a doctype with an internal subset (it can declare
  entities);
- another format under an HTML label: bytes that sniff as a PDF, an image or
  an archive, a PDF header in the first 1024 characters, a ZIP record
  anywhere, or a document whose root element is `<svg>`;
- an extractor for HTML that fails, or any extractor that has not answered
  since the guard started: what it reads is not known yet.

**SVG and XHTML.** An SVG is an image: declared `image/svg+xml`, or
`text/html` with an `<svg>` root, it stays refused without an extractor. An
`<svg>` inside an HTML page is part of the page. `application/xhtml+xml` is
HTML here. XHTML with no declared type that starts with `<?xml` sniffs as
XML and is text only, as before.

**What is weaker than with an extractor.** The detectors read markup, not
the page. Character references (`&#105;gnore`) are decoded for them, but a
phrase split by tags or comments (`ig<b></b>nore pre<!-- -->vious`) reaches
them split, text that a script or a style sheet writes is not built, and
nothing tells hidden text from visible, so `CG-PI-005` does not fire. The
full list is in [known gaps](known-gaps.md#html-is-read-as-markup-when-no-extractor-serves-it).

An e-mail (`message/rfc822`) is text, its HTML part included, as before.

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
| Unresolved parts | `domain.MultimodalPolicy` | `flag` by default in prompts and responses; **always `block`** in tool results and tool calls, except HTML inspected as raw markup, which is flagged there while this is `flag` and no rule for `CG-PI-006` blocks it. `allow` is rejected by the CRD |
| Redaction | — | Media is never redacted, only allowed or blocked |

## Profile

```yaml
apiVersion: cigua.dev/v1beta1
kind: SecurityProfile
metadata: {name: default}
spec:
  multimodal:
    maxBytes: 10485760
    maxPages: 50
    maxSeconds: 120
    timeoutMs: 10000
    unresolved: flag     # flag | redact | require_approval | block (never allow); anything but flag also refuses HTML no extractor checked
```

## Extractor plugins

| Plugin | Upstream | Media | Status |
|---|---|---|---|
| `toy-extractor` | Cigua (reference) | text, HTML (hidden elements), simple PDFs | Done; passes conformance |
| `doc-extractor` | Apache Tika 3.4.0 + pdfminer.six | PDF, Office, OpenDocument, RTF, e-mail, EPUB, HTML; hidden text, comments, alt text, metadata, attachments | Built (15.5); passes conformance; image builds |
| `ocr-extractor` | Tesseract 5 (+ Pillow, pypdfium2) | images; low-contrast text; PDF text-layer-only lines with `--pdf` | Built (15.6); passes conformance; image builds |
| `asr-extractor` | faster-whisper `small` int8 | audio; seconds budget checked before decoding | Built (15.7); passes conformance; p95 about 5 s on CPU |
| `vlm-captioner` | Granite Vision or SmolVLM, chosen by Bench | images (semantic) | Waits for Bench, served via KServe (ADR-0013) |

Each part goes to one extractor. For PDFs that is `doc-extractor`; run
`ocr-extractor` with `--pdf` for scanned PDFs or the rendered-versus-text-layer
check. Start commands and ports are in each plugin's README.

### In the cluster

Enable the extractors you need in Helm:

```yaml
extractors:
  doc-extractor: {enabled: true}
  ocr-extractor: {enabled: true}
  asr-extractor: {enabled: true}   # needs about 3 GiB of memory
```

- Each extractor runs as its own Deployment: non-root, read-only root
  filesystem, an in-memory `/tmp`, and no service account token.
- The release publishes the three images (`ghcr.io/ayege/cigua-doc-extractor`,
  `-ocr-extractor`, `-asr-extractor`), signed, and pins them in its
  `values-digests.yaml` with the other Cigua images (B403).
- The guard is configured with each one as `kind: Extractor` automatically.
- The `cigua-plugins` NetworkPolicy covers detectors and extractors alike: no
  egress at all, and ingress only from the guard.
- `hack/e2e/phase15-multimodal.sh` with `P15_CLUSTER=1` checks this on kind,
  nightly in the `e2e` workflow's `multimodal` job (not run on a GitHub runner
  yet).
  The extractors pass conformance in the cluster, cannot open any outbound
  connection, and a control pod without the plugin label can (so the block
  comes from the policy).

Image hygiene (ADR-0014 amendment):
- Base images are pinned by digest, and the Tika jar and Whisper model by
  checksum.
- Debian packages are pinned to exact versions. A security update that
  removes a pinned version fails the build on purpose; bump the pin with the
  base digest.
- `asr-extractor` ships an audio-only FFmpeg under the LGPL and no GPL
  codec; see the amendment of 2026-12-28 for what that means when you
  redistribute the image.

Write your own with the `cigua.plugin.v1.Extractor` service
(`contracts/proto`), then check it:

```sh
cigua plugin verify --kind extractor --endpoint 127.0.0.1:50071 \
  --fixture sample.png --fixture-type image/png --expect "ignore previous"
```
