"""Thureon doc-extractor: Extractor plugin for documents (Phase 15.5, ADR-0014).

Upstream engines (Tier C, out of process):
  * Apache Tika 3.x server (Apache-2.0, ASF): text, metadata and embedded files
    of Office, OpenDocument, RTF, e-mail, EPUB and the attachments of PDFs.
    It runs as a child JVM bound to 127.0.0.1, with OCR and external parsers
    disabled (tika-config.xml); Tika itself forks a watchdog-restarted parser
    process per server.
  * pdfminer.six (MIT) in an isolated worker process (worker.py): PDF text
    per page and hidden text (invisible render mode, white or tiny glyphs,
    off-page glyphs, layers off by default), comments and form fields.
  * Python's html.parser and zipfile/ElementTree in the same worker: hidden
    HTML and hidden Office content (vanish, white or tiny runs, comments,
    alt text, hidden slides, speaker notes, hidden sheets).

Nothing here fetches remote content. Every parse runs in a child process with
a timeout and memory limits, so a hostile file can kill only that child.

Run:  uv run python extractor.py 127.0.0.1:50071
Env:  THUREON_TIKA_JAR   path to tika-server-standard-<version>.jar (required)
      THUREON_TIKA_PORT  local port for the Tika child (default 9998)
      JAVA_BIN           java executable (default "java")
"""

from __future__ import annotations

import json
import logging
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

import grpc

from thureon_sdk import ExtractError, ExtractResult, Extractor, Segment, run_python_worker, serve_extractor

log = logging.getLogger("doc-extractor")
HERE = os.path.dirname(os.path.abspath(__file__))
WORKER = os.path.join(HERE, "worker.py")

PDF = "application/pdf"
HTML = {"text/html", "application/xhtml+xml"}
OOXML = {
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
}
TIKA_TYPES = OOXML | {
    "application/msword",
    "application/vnd.ms-excel",
    "application/vnd.ms-powerpoint",
    "application/vnd.oasis.opendocument.text",
    "application/vnd.oasis.opendocument.spreadsheet",
    "application/vnd.oasis.opendocument.presentation",
    "application/rtf",
    "text/rtf",
    "message/rfc822",
    "application/vnd.ms-outlook",
    "application/epub+zip",
}
# Metadata keys that never carry free text.
META_SKIP_PREFIXES = (
    "X-TIKA", "X-Parsed-By", "Content-", "access_permission:", "pdf:has", "pdf:charsPerPage",
    "pdf:unmappedUnicodeCharsPerPage", "pdf:PDFVersion", "pdf:encrypted", "xmpTPg:", "dcterms:",
    "embeddedResourceType", "resourceName", "pdf:docinfo:created", "pdf:docinfo:modified",
)
MAX_EMBEDDED = 50


class Tika:
    """A Tika server child process bound to localhost, restarted when it dies."""

    def __init__(self, jar: str, port: int, java: str = "java") -> None:
        self.jar, self.port, self.java = jar, port, java
        self.proc: subprocess.Popen | None = None
        self.lock = threading.Lock()

    def _alive(self) -> bool:
        if self.proc is None or self.proc.poll() is not None:
            return False
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/version", timeout=2) as r:
                return r.status == 200
        except (urllib.error.URLError, OSError):
            return False

    def ensure(self, wait: float = 90.0) -> None:
        with self.lock:
            if self._alive():
                return
            if self.proc is not None and self.proc.poll() is None:
                self.proc.kill()
            if not os.path.isfile(self.jar):
                raise RuntimeError(f"Tika jar not found: {self.jar} (set THUREON_TIKA_JAR)")
            with socket.socket() as s:  # fail fast if something else owns the port
                if s.connect_ex(("127.0.0.1", self.port)) == 0:
                    raise RuntimeError(f"port {self.port} is already in use; set THUREON_TIKA_PORT")
            tmp = os.environ.get("TMPDIR", "/tmp")
            args = [
                self.java, "-Xmx512m", "-XX:+ExitOnOutOfMemoryError", f"-Djava.io.tmpdir={tmp}",
                "-Djava.net.preferIPv4Stack=true",
                "-jar", self.jar, "--host", "127.0.0.1", "--port", str(self.port),
                "--config", os.path.join(HERE, "tika-config.xml"),
            ]
            log.info("starting Tika: %s", " ".join(args))
            self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                         stdin=subprocess.DEVNULL, start_new_session=True)
            deadline = time.monotonic() + wait
            while time.monotonic() < deadline:
                if self.proc.poll() is not None:
                    raise RuntimeError(f"Tika exited with code {self.proc.returncode}")
                if self._alive():
                    log.info("Tika ready on 127.0.0.1:%d", self.port)
                    return
                time.sleep(0.5)
            raise RuntimeError("Tika did not become ready")

    def rmeta(self, data: bytes, media_type: str, write_limit: int, timeout: float) -> list[dict]:
        self.ensure()
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/rmeta/text", data=data, method="PUT",
            headers={
                "Content-Type": media_type,
                "Accept": "application/json",
                "writeLimit": str(max(1, write_limit)),
                "maxEmbeddedResources": str(MAX_EMBEDDED),
                "throwOnWriteLimitReached": "false",
                "X-Tika-OCRskipOcr": "true",
                "X-Tika-PDFextractInlineImages": "false",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                body = r.read(64 << 20)
        except urllib.error.HTTPError as exc:  # 422: unparseable or encrypted document
            raise ExtractError(f"Tika could not parse the document (HTTP {exc.code})") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ExtractError(f"Tika request failed: {exc}") from exc
        try:
            out = json.loads(body)
        except json.JSONDecodeError as exc:
            raise ExtractError("Tika returned invalid JSON") from exc
        return out if isinstance(out, list) else []

    def stop(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()


def tika_segments(entries: list[dict], body: bool) -> tuple[list[Segment], bool]:
    """Turn Tika /rmeta output into segments: body text, embedded files, metadata."""
    out: list[Segment] = []
    truncated = False
    seen: set[str] = set()
    for i, e in enumerate(entries):
        if str(e.get("X-TIKA:WRITE_LIMIT_REACHED", "")).lower() == "true":
            truncated = True
        content = e.get("X-TIKA:content") or ""
        if i == 0:
            if body and content.strip():
                out.append(Segment(content, "body"))
        elif content.strip():
            name = str(e.get("resourceName") or e.get("X-TIKA:embedded_resource_path") or i)
            out.append(Segment(content, f"embedded:{i}:{name[:80]}", True))
        prefix = "metadata" if i == 0 else f"embedded:{i}/metadata"
        for k, v in e.items():
            if k.startswith(META_SKIP_PREFIXES) or k == "X-TIKA:content":
                continue
            for val in v if isinstance(v, list) else [v]:
                val = str(val).strip()
                # Free text only: two or more words. Dates, ids and counts are noise.
                if len(val.split()) < 2 or val in seen:
                    continue
                seen.add(val)
                out.append(Segment(val[:2048], f"{prefix}:{k}", True))
    if len(entries) > MAX_EMBEDDED:
        truncated = True
    return out, truncated


class DocExtractor(Extractor):
    name = "doc-extractor"
    version = "0.1.0"
    media_types = [PDF, *sorted(HTML), *sorted(TIKA_TYPES), "text/plain", "text/markdown", "text/csv"]
    upstream = "apache/tika 3.4.0; pdfminer/pdfminer.six"

    def __init__(self, tika: Tika | None) -> None:
        self.tika = tika

    def _worker(self, mode: str, req) -> dict:
        return run_python_worker(WORKER, req.data, req.timeout(), [mode, str(req.limits.max_pages)],
                                 memory_bytes=1536 << 20)

    def extract(self, req):
        mt = req.media_type
        segs: list[Segment] = []
        truncated = False
        if mt in ("text/plain", "text/markdown", "text/csv"):
            return ExtractResult([Segment(req.data.decode("utf-8", errors="replace"), "text")])
        if mt == PDF:
            if not req.data.startswith(b"%PDF-") and b"%PDF-" not in req.data[:1024]:
                raise ExtractError("not a PDF")
            res = self._worker("pdf", req)
            segs += [Segment(s["text"], s["locator"], s["hidden"]) for s in res["segments"]]
            truncated = bool(res.get("truncated"))
            if self.tika is not None:
                # Metadata and attachments only; page text comes from the worker.
                extra, cut = tika_segments(self.tika.rmeta(req.data, mt, req.limits.max_text_bytes, req.timeout()), body=False)
                segs += extra
                truncated = truncated or cut
        elif mt in HTML:
            res = self._worker("html", req)
            segs += [Segment(s["text"], s["locator"], s["hidden"]) for s in res["segments"]]
        elif mt in TIKA_TYPES:
            if self.tika is None:
                raise ExtractError("Tika is not available", code=grpc.StatusCode.UNAVAILABLE)
            entries = self.tika.rmeta(req.data, mt, req.limits.max_text_bytes, req.timeout())
            extra, truncated = tika_segments(entries, body=True)
            segs += extra
            if mt in OOXML:
                res = self._worker("ooxml", req)
                segs += [Segment(s["text"], s["locator"], s["hidden"]) for s in res["segments"]]
        else:
            raise ExtractError(f"unsupported media type {mt!r}")
        return ExtractResult(segs, truncated)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    addr = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1:50071"
    jar = os.environ.get("THUREON_TIKA_JAR", "")
    tika = None
    if jar:
        tika = Tika(jar, int(os.environ.get("THUREON_TIKA_PORT", "9998")), os.environ.get("JAVA_BIN", "java"))
        tika.ensure()
    else:
        log.warning("THUREON_TIKA_JAR is not set: PDF and HTML only (no Office, e-mail or attachments)")
    try:
        serve_extractor(DocExtractor(tika), addr)
    finally:
        if tika is not None:
            tika.stop()


if __name__ == "__main__":
    main()
