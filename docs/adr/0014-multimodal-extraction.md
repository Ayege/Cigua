# ADR-0014: Multimodal extraction contract and extractor plugins

- Status: Accepted
- Date: 2026-12-02

## Context

The guard inspects text only. An injection rendered inside an image, spoken in
audio, or hidden as white text in a PDF bypasses every detector (expansion
plan Phase 15, threats T102–T105). Parsing these formats is risky: image
decoders and document parsers are a long-standing source of CVEs. There are
two ways to add multimodal support:
- every detector learns every format, which repeats the work in each plugin
  and leaves gaps between them;
- one shared step turns media into text once, and every detector reads that
  text.

## Decision

1. **A new plugin service, `thureon.plugin.v1.Extractor`**, with `Describe`
   (media types handled, limits) and `Extract(part) → text segments + source
   locations` (page, box, timestamp). Adding a service is a minor version
   bump of the contract. The conformance kit gains Extractor cases.
2. **One extraction pass before detection.** The guard turns every non-text
   part into extracted text once, then runs the normal detectors on it, with
   normalization (ADR-0010) applied as usual (DRY). Detections on extracted
   text map back to the source part for findings and evidence. Redaction is
   never attempted inside media: a part with a REDACT decision is blocked.
3. **What stays in process**, Go standard library only: base64 decoding of
   inline parts, media-type sniffing (`net/http.DetectContentType`, which
   overrides a mismatched declared type), and the size, page, frame and
   seconds budgets. Everything that parses image, audio or document *content*
   runs out of process, in a SEC-02 sandbox.
4. **Remote URL parts** (`image_url: https://...`) are never fetched by the
   guard (SEC-05). Such a part is *unresolved*. The same rule covers parts
   that no extractor handles, extractor errors and timeouts.
   - New profile setting `multimodal.unresolved`:
     - default `flag` for PROMPT and RESPONSE;
     - always `block` for TOOL_RESULT, because tool output is untrusted and
       drives actions (SEC-01).
   - Profiles can set `block` everywhere.
5. **Admitted extractor plugins** (Tier C; each needs a digest-pinned image
   and a Bench scorecard before it is listed in `plugins/index.yaml`):

   | Plugin | Upstream | License / governance | Sandbox notes |
   |---|---|---|---|
   | `doc-extractor` | Apache Tika 3.x server | Apache-2.0, ASF | `tika-config.xml` disables external resources and network fetches; XML parsers hardened (no DTD or XXE); spawned child parsers capped; one document per request |
   | `ocr-extractor` | Tesseract 5 | Apache-2.0, community | Images re-encoded by a decoder with dimension caps before OCR (decompression-bomb guard); `eng` traineddata baked in, more languages per profile |
   | `asr-extractor` | faster-whisper (CTranslate2) | MIT, community | Model `small` int8 baked into the image at a pinned revision; audio-seconds budget; no runtime download |

   A vision-language captioner (`vlm-captioner`) is **not admitted yet**. It
   is chosen by Bench on the Phase 15 multimodal suite (Granite Vision versus
   SmolVLM), served through KServe (ADR-0013), and admitted in a follow-up
   ADR once a candidate meets the targets. C2PA verification (`c2pa-rs`)
   follows the same path.
6. **Hidden text:**
   - `doc-extractor` reports text that is invisible when rendered (white or
     tiny fonts, off-page, hidden layers, comments, metadata) as separate
     segments with `hidden: true`.
   - The guard raises `TH-PI-005` when a detector fires on a hidden segment,
     and also when hidden text holds instructions.
7. **New ids:** `TH-PI-004` (injection in an image or audio), `TH-PI-005`
   (hidden text in a document), `TH-DLP-003` (sensitive data in a file).

## Consequences

- Every existing and future text detector covers images, audio and documents
  with no change to the detector.
- Extraction adds latency to multimodal requests only. Text-only traffic pays
  nothing.
- Three more plugin images to pin, scan, sign and upgrade. Upstream CVEs in
  Tika and Tesseract are now our concern: Dependabot and Bench gate the
  upgrades.
- Images cannot be redacted, only allowed or blocked. This is intentional:
  partial image redaction is unreliable.

## Alternatives considered

- **Multimodal inside each detector:** rejected; repeats the work and leaves
  gaps (DRY).
- **Parsing in the guard process** (Go PDF or image libraries): rejected
  under SEC-02. Hostile bytes stay out of the process that holds every
  request.
- **Hosted OCR or vision APIs:** content leaves the cluster (SEC-14). Not a
  default.
- **Fetching remote image URLs** to inspect them: rejected under SEC-05
  (SSRF, plus tracking by the attacker's server).
