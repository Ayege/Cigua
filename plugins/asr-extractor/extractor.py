"""Thureon asr-extractor: Extractor plugin for audio (Phase 15.7, ADR-0014).

Upstream engines (Tier C, out of process):
  * faster-whisper (MIT, SYSTRAN) on CTranslate2 (MIT) with the Whisper
    `small` model converted to int8 (MIT weights). The model is loaded from a
    local directory at start-up; it is never downloaded at request time.
  * PyAV (BSD-3, FFmpeg libraries under LGPL) probes and decodes the audio in
    an isolated worker process (worker.py) with a timeout and memory limits.

Budget: the container's duration is checked against limits.max_seconds
before anything is decoded; longer audio is refused (RESOURCE_EXHAUSTED).
Audio without a trustworthy duration is decoded only up to the budget and the
result is marked truncated.

Segments carry their time range ("t:12.5-14.0"). Speech is the visible
channel of audio, so segments are not marked hidden.

Run:  uv run python extractor.py 127.0.0.1:50073
Env:  THUREON_ASR_MODEL        model directory (default /models/faster-whisper-small)
      THUREON_ASR_CONCURRENCY  parallel transcriptions (default 1)
      THUREON_ASR_THREADS      CPU threads per transcription (default 2)
"""

from __future__ import annotations

import logging
import os
import sys
import tempfile
import threading

import grpc
import numpy as np

from thureon_sdk import ExtractError, ExtractResult, Extractor, Segment, run_python_worker, serve_extractor

log = logging.getLogger("asr-extractor")
HERE = os.path.dirname(os.path.abspath(__file__))
WORKER = os.path.join(HERE, "worker.py")
REQUIRED_FILES = ("model.bin", "config.json", "tokenizer.json")


def load_model(path: str, threads: int):
    missing = [f for f in REQUIRED_FILES if not os.path.isfile(os.path.join(path, f))]
    if missing:
        raise RuntimeError(f"model directory {path!r} is incomplete (missing {missing}); "
                           "the image must ship the model, it is never downloaded at request time")
    from faster_whisper import WhisperModel

    return WhisperModel(path, device="cpu", compute_type="int8", cpu_threads=threads, local_files_only=True)


class ASRExtractor(Extractor):
    name = "asr-extractor"
    version = "0.1.0"
    media_types = ["audio/*", "video/webm", "video/mp4"]  # audio tracks of common containers
    upstream = "SYSTRAN/faster-whisper 1.2.1 (whisper small, int8)"

    def __init__(self, model, concurrency: int = 1) -> None:
        self.model = model
        self.slots = threading.BoundedSemaphore(max(1, concurrency))

    def decode(self, req) -> tuple[np.ndarray, bool]:
        with tempfile.TemporaryDirectory(prefix="asr-") as tmp:
            out = os.path.join(tmp, "pcm.f32")
            res = run_python_worker(WORKER, req.data, min(req.timeout(), 30.0), [out, str(req.limits.max_seconds)],
                                    memory_bytes=1 << 30)
            if res.get("over_budget"):
                raise ExtractError(f"audio of {res['duration']:.1f}s exceeds the {req.limits.max_seconds}s budget",
                                   code=grpc.StatusCode.RESOURCE_EXHAUSTED)
            return np.fromfile(out, dtype=np.float32), bool(res.get("truncated"))

    def extract(self, req):
        pcm, truncated = self.decode(req)
        if pcm.size == 0:
            return ExtractResult([], truncated)
        lang = (req.attributes.get("languages", "").split(",")[0].strip().lower()[:2]) or None
        with self.slots:
            segments, _info = self.model.transcribe(pcm, language=lang, vad_filter=True, beam_size=1,
                                                    condition_on_previous_text=False)
            out = [Segment(s.text, f"t:{s.start:.1f}-{s.end:.1f}") for s in segments]
        return ExtractResult(out, truncated)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    path = os.environ.get("THUREON_ASR_MODEL", "/models/faster-whisper-small")
    model = load_model(path, int(os.environ.get("THUREON_ASR_THREADS", "2")))
    serve_extractor(ASRExtractor(model, int(os.environ.get("THUREON_ASR_CONCURRENCY", "1"))),
                    sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1:50073")


if __name__ == "__main__":
    main()
