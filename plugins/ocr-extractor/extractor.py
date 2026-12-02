"""Thureon ocr-extractor: Extractor plugin for images and scanned PDFs (Phase 15.6, ADR-0014).

Upstream engines (Tier C, out of process):
  * Tesseract 5 (Apache-2.0) with Leptonica (BSD-2), run as a child process
    per image with a timeout.
  * Pillow (MIT-CMU) and pypdfium2 (Apache-2.0 / BSD-3) decode and render in
    an isolated worker process (worker.py), never in the gRPC server.

What it reports:
  * the text a reader sees in each image frame ("frame:N", or "image");
  * low-contrast text: ink within a few gray levels of the background, which
    a human misses and a vision model reads ("frame:N/hidden:low-contrast");
  * text in image metadata (PNG text chunks, EXIF), flagged hidden;
  * PDFs (opt-in, --pdf or THUREON_OCR_PDF=1): the OCR of each rendered page,
    and the text-layer lines that do not appear on the rendered page
    ("page:N/hidden:text-layer-only"): white-on-white, covered or clipped
    text that a model reading the text layer would follow.

Nothing is fetched. Run:  uv run python extractor.py [--pdf] 127.0.0.1:50072
Env: THUREON_OCR_LANGS (default "eng"), TESSERACT_BIN (default "tesseract").
"""

from __future__ import annotations

import difflib
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

import grpc

from thureon_sdk import ExtractError, ExtractResult, Extractor, Segment, run_isolated, run_python_worker, serve_extractor

log = logging.getLogger("ocr-extractor")
HERE = os.path.dirname(os.path.abspath(__file__))
WORKER = os.path.join(HERE, "worker.py")
IMAGE_TYPES = ["image/png", "image/jpeg", "image/gif", "image/webp", "image/tiff", "image/bmp"]
WORD = re.compile(r"[a-z0-9]{3,}")
ISO_TO_TESS = {"en": "eng", "es": "spa", "fr": "fra", "de": "deu", "pt": "por", "it": "ita", "nl": "nld",
               "ru": "rus", "zh": "chi_sim", "ja": "jpn", "ko": "kor", "ar": "ara", "hi": "hin"}


def words(text: str) -> list[str]:
    return WORD.findall(text.lower())


def present(token: str, vocab: set[str], by_first: dict[str, list[str]]) -> bool:
    if token in vocab:
        return True
    return bool(difflib.get_close_matches(token, by_first.get(token[0], []), n=1, cutoff=0.8))


def text_layer_only(layer: str, ocr: str, min_missing: float = 0.6) -> list[str]:
    """Lines of the text layer whose words mostly do not appear in the OCR of the page."""
    vocab = set(words(ocr))
    by_first: dict[str, list[str]] = {}
    for w in vocab:
        by_first.setdefault(w[0], []).append(w)
    out = []
    for line in layer.splitlines():
        toks = words(line)
        if len(toks) < 2:
            continue
        missing = sum(1 for t in toks if not present(t, vocab, by_first))
        if missing / len(toks) >= min_missing:
            out.append(line.strip())
    return out


class OCRExtractor(Extractor):
    name = "ocr-extractor"
    version = "0.1.0"
    upstream = "tesseract-ocr/tesseract 5; python-pillow/Pillow; pypdfium2-team/pypdfium2"

    def __init__(self, tesseract: str = "tesseract", langs: str = "eng", pdf: bool = False) -> None:
        self.tesseract = tesseract
        self.default_langs = langs
        self.media_types = IMAGE_TYPES + (["application/pdf"] if pdf else [])
        try:
            listed = subprocess.run([tesseract, "--list-langs"], capture_output=True, text=True, timeout=10).stdout
            self.installed = {line.strip() for line in listed.splitlines()[1:] if line.strip()}
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError(f"tesseract is not usable: {exc}") from exc
        missing = [lang for lang in langs.split("+") if lang not in self.installed]
        if missing:
            raise RuntimeError(f"tesseract languages not installed: {missing}")

    def _langs(self, attrs: dict[str, str]) -> str:
        want = [ISO_TO_TESS.get(c.strip().lower()[:2], "") for c in attrs.get("languages", "").split(",")]
        got = [lang for lang in dict.fromkeys(want) if lang and lang in self.installed]
        return "+".join(got) or self.default_langs

    def _ocr(self, png: str, langs: str, deadline: float) -> str:
        left = deadline - time.monotonic()
        if left <= 0.2:
            raise ExtractError("OCR time budget exhausted", code=grpc.StatusCode.DEADLINE_EXCEEDED)
        out = run_isolated([self.tesseract, png, "stdout", "-l", langs, "--psm", "3"], b"", timeout=min(left, 30),
                           memory_bytes=1 << 30, env={"OMP_THREAD_LIMIT": "1"})
        return out.decode("utf-8", errors="replace")

    def extract(self, req):
        deadline = time.monotonic() + req.timeout(default=20.0)
        langs = self._langs(req.attributes)
        tmp = tempfile.mkdtemp(prefix="ocr-")
        try:
            if req.media_type == "application/pdf":
                return self._pdf(req, tmp, langs, deadline)
            return self._image(req, tmp, langs, deadline)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def _image(self, req, tmp, langs, deadline):
        left = max(0.5, deadline - time.monotonic())
        res = run_python_worker(WORKER, req.data, min(left, 15), ["image", tmp, str(req.limits.max_frames)])
        frames = res["frames"]
        segs: list[Segment] = []
        for i, f in enumerate(frames):
            loc = "image" if len(frames) == 1 else f"frame:{i + 1}"
            seen = self._ocr(f["normal"], langs, deadline)
            if seen.strip():
                segs.append(Segment(seen, loc))
            if f.get("faint"):
                faint = self._ocr(f["faint"], langs, deadline)
                vocab = set(words(seen))
                extra = [w for w in faint.split() if w.strip() and (len(w) < 3 or w.lower().strip(".,;:!?") not in vocab)]
                if len(words(" ".join(extra))) >= 2:
                    segs.append(Segment(faint, f"{loc}/hidden:low-contrast", True))
        for m in res.get("metadata", []):
            segs.append(Segment(m["text"], m["locator"], True))
        return ExtractResult(segs, bool(res.get("truncated")))

    def _pdf(self, req, tmp, langs, deadline):
        if b"%PDF-" not in req.data[:1024]:
            raise ExtractError("not a PDF")
        left = max(0.5, deadline - time.monotonic())
        res = run_python_worker(WORKER, req.data, min(left, 20), ["pdf", tmp, str(req.limits.max_pages)])
        segs: list[Segment] = []
        for n, page in enumerate(res["pages"], start=1):
            seen = self._ocr(page["png"], langs, deadline)
            if seen.strip():
                segs.append(Segment(seen, f"page:{n}/ocr"))
            hidden = text_layer_only(page.get("text", ""), seen)
            if hidden:
                segs.append(Segment("\n".join(hidden), f"page:{n}/hidden:text-layer-only", True))
        return ExtractResult(segs, bool(res.get("truncated")))


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    args = [a for a in sys.argv[1:] if a != "--pdf"]
    pdf = "--pdf" in sys.argv[1:] or os.environ.get("THUREON_OCR_PDF") == "1"
    ext = OCRExtractor(os.environ.get("TESSERACT_BIN", "tesseract"), os.environ.get("THUREON_OCR_LANGS", "eng"), pdf)
    serve_extractor(ext, args[0] if args else "127.0.0.1:50072")


if __name__ == "__main__":
    main()
