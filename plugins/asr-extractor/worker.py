"""Isolated audio probe and decoder for asr-extractor (run as `python -I worker.py OUT.f32 MAX_SECONDS`).

Reads an audio file on stdin, checks its duration against the budget
**before decoding**, then decodes at most MAX_SECONDS of the first audio
stream to 16 kHz mono float32 PCM in OUT.f32, and prints JSON:

    {"seconds": <decoded>, "duration": <container duration or null>, "truncated": bool}

It prints {"over_budget": true, "duration": ...} instead when the container
says the audio is longer than the budget: nothing is decoded.

Container and codec parsing (PyAV, BSD-3, over FFmpeg's LGPL libraries) runs
only here, in a child process with a timeout and memory limits (SEC-02). The
transcription model in the server process reads only the plain PCM samples.
"""

from __future__ import annotations

import json
import sys
from io import BytesIO

RATE = 16000


def main() -> int:
    out_path, max_seconds = sys.argv[1], float(sys.argv[2])
    data = sys.stdin.buffer.read()
    try:
        import av
        import numpy as np

        container = av.open(BytesIO(data), mode="r")
        streams = [s for s in container.streams if s.type == "audio"]
        if not streams:
            raise ValueError("no audio stream")
        stream = streams[0]
        duration = None
        if container.duration:
            duration = container.duration / 1_000_000
        elif stream.duration and stream.time_base:
            duration = float(stream.duration * stream.time_base)
        if duration is not None and duration > max_seconds:
            sys.stdout.write(json.dumps({"over_budget": True, "duration": duration}))
            return 0

        resampler = av.AudioResampler(format="flt", layout="mono", rate=RATE)
        limit = int(max_seconds * RATE)
        chunks, n, truncated = [], 0, False
        for frame in container.decode(stream):
            for out in resampler.resample(frame):
                arr = out.to_ndarray().reshape(-1)
                chunks.append(arr)
                n += arr.size
            if n >= limit:
                truncated = True  # the header lied or had no duration: hard cap
                break
        if not truncated:
            for out in resampler.resample(None):
                arr = out.to_ndarray().reshape(-1)
                chunks.append(arr)
                n += arr.size
        pcm = np.concatenate(chunks)[:limit].astype("float32") if chunks else np.zeros(0, dtype="float32")
        pcm.tofile(out_path)
        container.close()
    except Exception as exc:
        print(f"{type(exc).__name__}: {exc}"[:300], file=sys.stderr)
        return 1
    sys.stdout.write(json.dumps({"seconds": pcm.size / RATE, "duration": duration, "truncated": truncated}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
