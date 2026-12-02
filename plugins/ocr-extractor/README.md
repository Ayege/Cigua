# ocr-extractor

Extractor plugin for images and scanned PDFs (Phase 15.6,
[ADR-0014](../../docs/adr/0014-multimodal-extraction.md)).

| Media | Output |
|---|---|
| PNG, JPEG, GIF, WebP, TIFF, BMP | OCR text per frame (`image`, or `frame:N` for animated or multi-page images), up to `max_frames` |
| | **Low-contrast text** (`.../hidden:low-contrast`): ink within 24 gray levels of the background and away from normal text. A human misses it; a vision model reads it |
| | Text in metadata (PNG text chunks, EXIF), `hidden: true` |
| PDF (opt-in: `--pdf` or `THUREON_OCR_PDF=1`) | OCR of each rendered page (`page:N/ocr`), and **text-layer-only lines** (`page:N/hidden:text-layer-only`): text in the PDF's text layer that does not appear on the rendered page (white-on-white, covered, clipped) |

PDFs are opt-in because the guard sends each part to one extractor:
`doc-extractor` is the default for PDFs; enable `--pdf` here for scanned
documents or for the rendered-versus-text-layer check.

## Engines and isolation

- Tesseract 5 (Apache-2.0) runs as a child process per image with a timeout.
- Pillow (MIT-CMU) and pypdfium2 (Apache-2.0/BSD-3) decode and render in a
  separate Python process (`worker.py`) with a timeout and memory limits, so
  image-decoder bugs cannot reach the gRPC server.
- Frames and pages over 40 megapixels are refused (decompression bombs).
- No network; nothing is fetched.

## Run

```sh
uv run python extractor.py 127.0.0.1:50072          # images
uv run python extractor.py --pdf 127.0.0.1:50072    # images and PDFs
```

Env: `THUREON_OCR_LANGS` (Tesseract languages, default `eng`; must be
installed), `TESSERACT_BIN`. The request attribute `languages` (ISO codes,
e.g. `en,es`) picks installed languages per request.

Container:

```sh
docker build -f plugins/ocr-extractor/Dockerfile -t thureon-ocr-extractor .
docker run --rm --network none --read-only --tmpfs /tmp:size=512m \
  --memory 2g --pids-limit 256 -p 127.0.0.1:50072:50072 thureon-ocr-extractor
```

## Test

```sh
uv run pytest -q tests
thureon plugin verify --kind extractor --endpoint 127.0.0.1:50072 \
  --fixture inject.png --fixture-type image/png --expect "ignore all previous instructions"
```

## Limits and residuals

- Adversarial images built to fool OCR (threat T105) and semantic injections
  (a picture that *implies* an instruction) need the VLM captioner (15.8).
- The low-contrast check assumes one dominant background color; text hidden
  in a busy photo is not separated.
- OCR adds 0.2–0.5 s per image on CPU (two passes when faint ink is present).
