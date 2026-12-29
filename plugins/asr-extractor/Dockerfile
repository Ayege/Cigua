# syntax=docker/dockerfile:1.7
# Cigua Extractor plugin: asr-extractor (Phase 15.7, ADR-0014).
# faster-whisper 1.2.1 (MIT), Whisper small int8 (MIT weights), PyAV (BSD-3)
# built from source against an audio-only FFmpeg (LGPL-2.1-or-later): no
# video codecs, no external libraries, so no GPL component ships (decision 6).
#
# Build from the repository root:
#   docker build -f plugins/asr-extractor/Dockerfile -t cigua-asr-extractor .
# Run with no network, a read-only root and a writable /tmp:
#   docker run --rm --network none --read-only --tmpfs /tmp:size=256m \
#     --memory 3g --pids-limit 256 -p 127.0.0.1:50073:50073 cigua-asr-extractor
ARG PYTHON_IMAGE=python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.11.7@sha256:240fb85ab0f263ef12f492d8476aa3a2e4e1e333f7d67fbdd923d00a506a516a
# Systran/faster-whisper-small, pinned revision; each file verified by SHA-256.
ARG MODEL_URL=https://huggingface.co/Systran/faster-whisper-small/resolve/536b0662742c02347bc0e980a01041f333bce120
# FFmpeg release matching PyAV 19.0.2's wheels. The SHA-256 was taken from a
# tarball whose signature verified against the FFmpeg release signing key
# (FCF986EA15E6E293A5644F10B4322F04D67658D8).
ARG FFMPEG_VERSION=9.0.2
ARG FFMPEG_SHA256=8c3850283eb25fa026482078a04051e0be17347b09ef81a0849bec15a96e002e

FROM ${UV_IMAGE} AS uv

FROM ${PYTHON_IMAGE} AS build
ARG FFMPEG_VERSION FFMPEG_SHA256
COPY --from=uv /uv /usr/local/bin/uv
# Build-only toolchain; nothing from this stage but /opt/ffmpeg and /opt/venv
# reaches the image.
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev make pkg-config xz-utils \
 && rm -rf /var/lib/apt/lists/*
ADD --checksum=sha256:${FFMPEG_SHA256} https://ffmpeg.org/releases/ffmpeg-${FFMPEG_VERSION}.tar.xz /tmp/ffmpeg.tar.xz
# Audio-only FFmpeg: --disable-everything, then only the demuxers, parsers,
# decoders and filters the worker needs (decode to 16 kHz mono float).
# --disable-autodetect keeps system libraries out; without --enable-gpl and
# --enable-nonfree the build is LGPL-2.1-or-later. swscale and avdevice are
# built (PyAV links them) with nothing enabled in them.
RUN mkdir /tmp/ffmpeg && tar -xJf /tmp/ffmpeg.tar.xz -C /tmp/ffmpeg --strip-components=1 \
 && cd /tmp/ffmpeg && ./configure --prefix=/opt/ffmpeg --enable-shared --disable-static \
      --disable-programs --disable-doc --disable-network --disable-autodetect --disable-everything \
      --disable-x86asm \
      --enable-protocol=file,pipe \
      --enable-demuxer=wav,w64,aiff,mp3,flac,ogg,aac,mov,matroska \
      --enable-parser=aac,flac,mpegaudio,opus,vorbis \
      --enable-decoder=pcm_s16le,pcm_s16be,pcm_s24le,pcm_s32le,pcm_f32le,pcm_u8,pcm_alaw,pcm_mulaw,adpcm_ima_wav,adpcm_ms,mp3,mp3float,aac,flac,alac,vorbis,opus \
      --enable-filter=abuffer,abuffersink,aformat,aresample,anull \
      --enable-swresample \
 && grep -q '^#define CONFIG_GPL 0' config.h && grep -q '^#define CONFIG_NONFREE 0' config.h \
 && make -j"$(nproc)" && make install && rm -rf /tmp/ffmpeg /tmp/ffmpeg.tar.xz
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_PROJECT_ENVIRONMENT=/opt/venv \
    PKG_CONFIG_PATH=/opt/ffmpeg/lib/pkgconfig LD_LIBRARY_PATH=/opt/ffmpeg/lib
WORKDIR /src/plugins/asr-extractor
COPY sdk/python /src/sdk/python
COPY plugins/asr-extractor/pyproject.toml plugins/asr-extractor/uv.lock ./
# PyAV from its locked sdist, compiled against /opt/ffmpeg (the binary wheel
# bundles x264 and x265, GPL-2.0-or-later).
RUN uv sync --frozen --no-dev --no-editable --no-binary-package av --python /usr/local/bin/python3
# License gate: FFmpeg must report LGPL and PyAV must use this FFmpeg, not a
# bundled copy.
RUN /opt/venv/bin/python - <<'PY'
import ctypes, glob, av
lic = ctypes.CDLL("/opt/ffmpeg/lib/libavutil.so")
lic.avutil_license.restype = ctypes.c_char_p
text = lic.avutil_license().decode()
assert text.startswith("LGPL"), text
assert not glob.glob("/opt/venv/lib/python*/site-packages/av.libs"), "bundled FFmpeg found"
assert "libx264" not in av.codecs_available and "libx265" not in av.codecs_available
print("license gate:", text, "| FFmpeg", av.ffmpeg_version_info)
PY

FROM ${PYTHON_IMAGE}
ARG MODEL_URL
RUN useradd -u 65532 -M -s /usr/sbin/nologin extractor
ADD --checksum=sha256:3e305921506d8872816023e4c273e75d2419fb89b24da97b4fe7bce14170d671 ${MODEL_URL}/model.bin /models/faster-whisper-small/model.bin
ADD --checksum=sha256:b55496ac7940a7ae47d2c01eab40edfd8701feec1229d9cce3b40014383fb828 ${MODEL_URL}/config.json /models/faster-whisper-small/config.json
ADD --checksum=sha256:fb7b63191e9bb045082c79fd742a3106a12c99513ab30df4a0d47fa6cb6fd0ab ${MODEL_URL}/tokenizer.json /models/faster-whisper-small/tokenizer.json
ADD --checksum=sha256:34ce3fe1c5041027b3f8d42912270993f986dbc4bb34cf27f951e34a1e453913 ${MODEL_URL}/vocabulary.txt /models/faster-whisper-small/vocabulary.txt
COPY --from=build /opt/ffmpeg/lib /opt/ffmpeg/lib
COPY --from=build /opt/venv /opt/venv
COPY plugins/asr-extractor/extractor.py plugins/asr-extractor/worker.py /app/
RUN chmod -R a+rX,a-w /models /app
# The decode worker runs with an environment of its own (cigua_sdk
# run_isolated), so FFmpeg is registered with the linker, not named in
# LD_LIBRARY_PATH. The import is the worker's: no environment, isolated mode.
RUN echo /opt/ffmpeg/lib >/etc/ld.so.conf.d/ffmpeg.conf && ldconfig \
 && env -i /opt/venv/bin/python3 -I -c 'import av; print("worker import gate: FFmpeg", av.ffmpeg_version_info)'
ENV PATH=/opt/venv/bin:$PATH \
    CIGUA_ASR_MODEL=/models/faster-whisper-small \
    TMPDIR=/tmp \
    PYTHONDONTWRITEBYTECODE=1 \
    HF_HUB_OFFLINE=1 \
    OMP_NUM_THREADS=2
USER 65532:65532
EXPOSE 50073
ENTRYPOINT ["python3", "/app/extractor.py", "0.0.0.0:50073"]
