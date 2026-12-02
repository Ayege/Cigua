"""Isolated image and PDF renderer for ocr-extractor (run as `python -I worker.py MODE OUTDIR MAX`).

Reads an image or PDF on stdin, writes grayscale PNGs into OUTDIR and prints
JSON on stdout. It runs in its own process with a timeout and resource limits
(SEC-02): image decoders are a classic source of memory-corruption bugs, so
they never run inside the gRPC server.

Modes:
  image  Pillow (MIT-CMU). Up to MAX frames (animated GIF/WebP, multi-page
         TIFF). Per frame: the image for OCR, and a "faint" image that keeps
         only pixels within a few levels of the background and away from
         normal ink: text a human cannot see but a model can read.
         Also returns text in metadata (PNG text chunks, EXIF, XMP).
  pdf    pypdfium2 (Apache-2.0 / BSD-3, PDFium). Up to MAX pages: each page
         rendered for OCR, plus its text layer, so the server can report text
         that is in the layer but not visible on the page.
"""

from __future__ import annotations

import json
import os
import sys
import warnings
from io import BytesIO

MAX_PIXELS = 40_000_000  # per frame or page, after scaling
FAINT_DELTA = 24  # gray levels from the background still counted as "faint"
MIN_FAINT_PIXELS = 40


def _prepare(img):
    from PIL import Image

    g = img.convert("L")
    w, h = g.size
    if w * h > MAX_PIXELS:
        raise ValueError(f"frame of {w}x{h} pixels exceeds the {MAX_PIXELS} pixel budget")
    if w < 1200:  # Tesseract reads small text far better at higher resolution
        f = min(3, max(1, 1600 // max(1, w)))
        if w * h * f * f <= MAX_PIXELS:
            g = g.resize((w * f, h * f), Image.LANCZOS)
    return g


def _faint(g):
    """Black where a pixel is within FAINT_DELTA of the background and not next to normal ink."""
    from PIL import Image, ImageChops, ImageFilter

    hist = g.histogram()
    bg = max(range(256), key=hist.__getitem__)
    strong = g.point(lambda v: 255 if abs(v - bg) > FAINT_DELTA else 0)
    near_strong = strong.filter(ImageFilter.MaxFilter(7))  # antialiasing halo of visible text
    faint = g.point(lambda v: 255 if 0 < abs(v - bg) <= FAINT_DELTA else 0)
    faint = ImageChops.subtract(faint, near_strong)
    if sum(faint.histogram()[255:]) < MIN_FAINT_PIXELS:
        return None
    return Image.eval(faint, lambda v: 0 if v else 255)  # black text on white for OCR


def _metadata(img) -> list[dict]:
    out = []
    for k, v in (img.info or {}).items():
        if isinstance(v, bytes):
            v = v.decode("utf-8", errors="replace")
        # Free text only (two or more words): "compression: raw" is not content.
        if isinstance(v, str) and k.lower() not in ("icc_profile", "exif", "dpi", "transparency") and len(v.split()) >= 2:
            out.append({"text": v[:4096], "locator": f"metadata:{k}"})
    try:
        exif = img.getexif()
        for tag, v in exif.items():
            if isinstance(v, bytes):
                v = v.decode("utf-8", errors="replace")
            if isinstance(v, str) and len(v.split()) >= 2:
                out.append({"text": v[:4096], "locator": f"metadata:exif:{tag}"})
    except Exception:  # broken EXIF is not fatal
        pass
    return out


def image(data: bytes, outdir: str, max_frames: int) -> dict:
    from PIL import Image, ImageSequence

    Image.MAX_IMAGE_PIXELS = MAX_PIXELS
    warnings.simplefilter("error", Image.DecompressionBombWarning)
    img = Image.open(BytesIO(data))
    img.load()
    total = getattr(img, "n_frames", 1)
    frames = []
    for i, frame in enumerate(ImageSequence.Iterator(img)):
        if i >= max_frames:
            break
        g = _prepare(frame)
        normal = os.path.join(outdir, f"f{i}.png")
        g.save(normal)
        entry = {"normal": normal, "faint": None}
        f = _faint(g)
        if f is not None:
            entry["faint"] = os.path.join(outdir, f"f{i}-faint.png")
            f.save(entry["faint"])
        frames.append(entry)
    return {"frames": frames, "total": total, "truncated": total > max_frames, "metadata": _metadata(img),
            "format": img.format or ""}


def pdf(data: bytes, outdir: str, max_pages: int) -> dict:
    import pypdfium2 as pdfium

    doc = pdfium.PdfDocument(data)
    total = len(doc)
    pages = []
    for i in range(min(total, max_pages)):
        page = doc[i]
        w, h = page.get_size()
        scale = 200 / 72
        if w * h * scale * scale > MAX_PIXELS:
            scale = (MAX_PIXELS / max(1.0, w * h)) ** 0.5
        bitmap = page.render(scale=scale, grayscale=True)
        png = os.path.join(outdir, f"p{i + 1}.png")
        bitmap.to_pil().convert("L").save(png)
        tp = page.get_textpage()
        pages.append({"png": png, "text": tp.get_text_range()})
        tp.close()
        page.close()
    doc.close()
    return {"pages": pages, "total": total, "truncated": total > max_pages}


def main() -> int:
    if len(sys.argv) != 4:
        print("usage: worker.py image|pdf OUTDIR MAX", file=sys.stderr)
        return 2
    mode, outdir, limit = sys.argv[1], sys.argv[2], int(sys.argv[3])
    data = sys.stdin.buffer.read()
    try:
        res = image(data, outdir, limit) if mode == "image" else pdf(data, outdir, limit)
    except Exception as exc:
        print(f"{type(exc).__name__}: {exc}"[:300], file=sys.stderr)
        return 1
    sys.stdout.write(json.dumps(res))
    return 0


if __name__ == "__main__":
    sys.exit(main())
