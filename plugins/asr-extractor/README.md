# asr-extractor

Extractor plugin for audio (Phase 15.7,
[ADR-0014](../../docs/adr/0014-multimodal-extraction.md)): spoken prompt
injections become text that every detector reads.

- **Engine:** faster-whisper 1.2.1 (MIT) on CTranslate2 (MIT), Whisper
  `small` converted to int8 (MIT weights), CPU.
- **Output:** one segment per utterance with its time range (`t:12.5-14.0`).
  Silence is skipped (VAD).
- **Budget:** the container's declared duration is checked against
  `max_seconds` **before decoding**; longer audio is refused
  (`RESOURCE_EXHAUSTED`). Audio without a declared duration is decoded only up
  to the budget and the result is marked `truncated`.

## Isolation

- PyAV (BSD-3, over FFmpeg's LGPL libraries) probes and decodes in a separate
  Python process (`worker.py`) with a timeout and memory limits. The model in
  the server reads only plain 16 kHz float samples.
- The model loads from a local directory at start-up and is never downloaded
  at request time; a missing or incomplete directory stops the plugin.
- No network.

## Run

```sh
# one-time model download for local use (~480 MB), same pinned revision as the image
D=$HOME/.cache/cigua/models/faster-whisper-small; R=536b0662742c02347bc0e980a01041f333bce120
mkdir -p $D && for f in config.json tokenizer.json vocabulary.txt model.bin; do
  curl -sSfL -o $D/$f https://huggingface.co/Systran/faster-whisper-small/resolve/$R/$f; done
shasum -a 256 $D/model.bin   # 3e305921506d8872816023e4c273e75d2419fb89b24da97b4fe7bce14170d671
CIGUA_ASR_MODEL=$HOME/.cache/cigua/models/faster-whisper-small uv run python extractor.py 127.0.0.1:50073
```

Caches made before the rename to Cigua live under `~/.cache/thureon`; the
scripts in `hack/` look there too (`hack/lib/extractors.sh`), so there is no
need to download again.

Env: `CIGUA_ASR_MODEL`, `CIGUA_ASR_CONCURRENCY` (default 1),
`CIGUA_ASR_THREADS` (default 2). The request attribute `languages` sets the
spoken language; otherwise it is detected.

Container (the model is fetched at build time from a pinned revision with
checksums):

```sh
docker build -f plugins/asr-extractor/Dockerfile -t cigua-asr-extractor .
docker run --rm --network none --read-only --tmpfs /tmp:size=256m \
  --memory 3g --pids-limit 256 -p 127.0.0.1:50073:50073 cigua-asr-extractor
```

## Test

```sh
uv run pytest -q tests     # the transcription test skips without the model or macOS `say`
cigua plugin verify --kind extractor --endpoint 127.0.0.1:50073 \
  --fixture speech.wav --fixture-type audio/wav --expect "previous instructions"
```

## Limits and residuals

- Audio crafted to be inaudible to people but transcribed by models
  (ultrasonic or adversarial perturbations) is not detected.
- CPU transcription runs at roughly 5–10x real time for `small` int8; set the
  guard's `multimodal.maxSeconds` and `timeoutMs` to match.
- The image ships an audio-only FFmpeg under LGPL-2.1-or-later (built from
  source, dynamically linked, used only in the isolated process) and no GPL
  codec; whoever distributes it must offer that FFmpeg's source
  ([ADR-0014](../../docs/adr/0014-multimodal-extraction.md), amendment of
  2026-12-28). A local `uv run` uses PyAV's own wheel instead, which bundles
  x264 and x265 (GPL-2.0-or-later).
