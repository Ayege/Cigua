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

1. **A new plugin service, `cigua.plugin.v1.Extractor`**, with `Describe`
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
   - The guard raises `CG-PI-005` when a detector fires on a hidden segment,
     and also when hidden text holds instructions.
7. **New ids:** `CG-PI-004` (injection in an image or audio), `CG-PI-005`
   (hidden text in a document), `CG-DLP-003` (sensitive data in a file).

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

## Amendment (2026-12-02): image hygiene and licensing (completion plan G6)

**Tika stays on 3.x.** The doc extractor pins Tika 3.4.0 by checksum. Moving
to 4.x needs its own ADR update and a Bench run (completion plan decision 3).

**Debian packages are pinned to exact versions,** matching the Debian
release of the digest-pinned base image (`python:3.13-slim-bookworm`):

| Image | Package | Version |
|---|---|---|
| doc-extractor | `openjdk-17-jre-headless` | `17.0.21.1+2-1~deb12u1` |
| ocr-extractor | `tesseract-ocr` | `5.3.0-2` |
| ocr-extractor | `tesseract-ocr-eng` | `1:4.1.0-2` |

The versions are build arguments, bumped together with the base digest. If a
Debian security update removes a pinned version, the build fails on purpose
rather than installing an unreviewed one. The asr extractor installs no
Debian packages.

**asr-extractor: licenses inside the image.** faster-whisper decodes audio
through PyAV, whose binary wheel bundles FFmpeg as shared libraries
(`av.libs/`). Inspected in the built image (PyAV 19.0.2):

- FFmpeg reports **LGPL-3.0-or-later** (`avutil_license`; built with
  `--enable-version3`, without `--enable-gpl` or `--enable-nonfree`);
- the wheel also bundles **`libx264` and `libx265` (GPL-2.0-or-later)**,
  linked into `libavcodec`, plus permissive or LGPL libraries (dav1d, opus,
  vpx, webp, gnutls and others).

Cigua uses PyAV only to decode audio, in an isolated child process
(`worker.py`), and never calls the video encoders. Using them is not what
creates the obligation, though: shipping them does. So:

- The core, the guard and every other image stay Apache-2.0. The extractor
  is a separate program that talks to the guard over gRPC; nothing GPL is
  linked into Cigua code.
- Anyone who **redistributes** the asr-extractor image must meet the GPL-2.0+
  and LGPL-3.0+ terms for those libraries: license texts and notices, and the
  corresponding source (or a written offer) for the exact versions shipped.
- Until a choice is made, the image stays `status: unpublished` and
  `tier: community` in `plugins/index.yaml`.

Options for publishing (user decision):

1. Publish with the obligations met: add a `licenses/` directory and a source
   offer to the image, and list the components in its SBOM.
2. Rebuild PyAV against an FFmpeg configured with only the audio decoders
   (no x264, x265 or other encoders). This gives an LGPL-only image, at the
   cost of building and maintaining that FFmpeg.

Option 2 is preferred for a published image. It is what the Dockerfile now
builds: see the amendment of 2026-12-28.

## Amendment (2026-12-11): one part's views are one inspection (B413, B468)

Since B62 and B360 a part whose bytes are text and also go to the extractor
(an ASCII PDF, an SVG, an upload of unknown binary with text in it) is seen
two ways: as written, by a reader that reads the bytes as text, and as the
extractor renders it. Both views are needed: the bytes hold what no
renderer shows (comments, metadata), and the renderer shows what the bytes
do not spell out. They used to be inspected apart: the text as written with
the message's typed text, the extracted text on its own and hidden text on
its own again. One instruction both views show was then two detections, two
published findings, two counts in `cigua_detections_total` and two entries
in session assessment.

Decision:

- The part's text as written takes the part's kind, like its extracted
  text, and all text of parts of one kind, direction and role is inspected
  in one content. What both views show is one detection.
- Hidden text is no longer a content of its own. The guard passes its byte
  ranges as `domain.Content.Hidden`, puts it first in the content, and the
  core derives `CG-PI-005` from a prompt-injection detection with a span in
  a hidden range. A detection with no span cannot say where it fired: in a
  content that holds hidden text it counts as hidden, so the hidden-text id
  is never lost (it can be reported for visible text of a document that
  also hides some). A caller of the Scan API that sets `hidden: "true"`
  still marks its whole content hidden.
- The text as written of an attachment is the attachment's, so it gets the
  attachment's provenance (untrusted, ADR-0016) and derives `CG-PI-004` and
  `CG-DLP-003` as the extracted text does, whether or not the part could be
  extracted.

## Amendment (2026-12-28): the asr-extractor image is built without the GPL codecs (G6, B286)

Option 2 of the licensing amendment above is done. The Dockerfile builds
FFmpeg 9.0.2 from its release tarball with `--disable-everything` and only
the audio demuxers, parsers, decoders and filters the worker needs, and
compiles PyAV 19.0.2 from source against it. The PyAV wheel, with its bundled
x264 and x265, is not in the image. The image was built and listed on
2026-12-28 (linux/arm64):

- FFmpeg reports **LGPL version 2.1 or later** (`avutil_license`). Its
  configuration has no `--enable-gpl`, `--enable-version3`,
  `--enable-nonfree` or external library, and PyAV sees 17 codecs, all audio.
- PyAV links only the FFmpeg libraries in `/opt/ffmpeg/lib` and the C
  library. There is no `av.libs` directory and no file named after x264 or
  x265.
- The other Python packages declare MIT, BSD, Apache-2.0, PSF or MPL-2.0
  (`tqdm`) licenses. Two of their wheels carry a GCC runtime library:
  `libgomp` in CTranslate2, and `libgfortran` inside NumPy's OpenBLAS. Both
  are GPL-3.0-or-later **with the GCC Runtime Library Exception**, which lets
  programs under any license ship them.
- The Debian base image has GPL programs of its own (bash, coreutils), as
  every image on that base does. The extractor does not link them.

The build fails if FFmpeg reports anything but LGPL, if PyAV brings its own
FFmpeg, or if x264 or x265 is among its codecs.

Running it showed that an image from the first version of this Dockerfile
could not transcribe anything. The decode worker runs with an environment of
its own, so it did not get the image's `LD_LIBRARY_PATH` and could not load
FFmpeg: every audio part was an extraction error. FFmpeg is now registered with the dynamic linker, the
worker's environment stays as small as it was, and the build imports PyAV
the way the worker does.

What is left before the image is published: whoever distributes it must
offer the FFmpeg source for the version shipped (LGPL-2.1 section 6; the
tarball's address and SHA-256 are in the Dockerfile, the license text is in
the image under `/usr/share/common-licenses/LGPL-2.1`). `plugins/index.yaml`
keeps `status: unpublished` until that is decided, and `tier: community`
until the plugin has a scorecard.
