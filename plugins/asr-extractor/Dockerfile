# syntax=docker/dockerfile:1.7
# Thureon Extractor plugin: asr-extractor (Phase 15.7, ADR-0014).
# faster-whisper 1.2.1 (MIT), Whisper small int8 (MIT weights), PyAV (BSD-3/LGPL FFmpeg).
#
# Build from the repository root:
#   docker build -f plugins/asr-extractor/Dockerfile -t thureon-asr-extractor .
# Run with no network, a read-only root and a writable /tmp:
#   docker run --rm --network none --read-only --tmpfs /tmp:size=256m \
#     --memory 3g --pids-limit 256 -p 127.0.0.1:50073:50073 thureon-asr-extractor
ARG PYTHON_IMAGE=python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.11.7@sha256:240fb85ab0f263ef12f492d8476aa3a2e4e1e333f7d67fbdd923d00a506a516a
# Systran/faster-whisper-small, pinned revision; each file verified by SHA-256.
ARG MODEL_URL=https://huggingface.co/Systran/faster-whisper-small/resolve/536b0662742c02347bc0e980a01041f333bce120

FROM ${UV_IMAGE} AS uv

FROM ${PYTHON_IMAGE} AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_PROJECT_ENVIRONMENT=/opt/venv
WORKDIR /src/plugins/asr-extractor
COPY sdk/python /src/sdk/python
COPY plugins/asr-extractor/pyproject.toml plugins/asr-extractor/uv.lock ./
RUN uv sync --frozen --no-dev --no-editable --python /usr/local/bin/python3

FROM ${PYTHON_IMAGE}
ARG MODEL_URL
RUN useradd -u 65532 -M -s /usr/sbin/nologin extractor
ADD --checksum=sha256:3e305921506d8872816023e4c273e75d2419fb89b24da97b4fe7bce14170d671 ${MODEL_URL}/model.bin /models/faster-whisper-small/model.bin
ADD --checksum=sha256:b55496ac7940a7ae47d2c01eab40edfd8701feec1229d9cce3b40014383fb828 ${MODEL_URL}/config.json /models/faster-whisper-small/config.json
ADD --checksum=sha256:fb7b63191e9bb045082c79fd742a3106a12c99513ab30df4a0d47fa6cb6fd0ab ${MODEL_URL}/tokenizer.json /models/faster-whisper-small/tokenizer.json
ADD --checksum=sha256:34ce3fe1c5041027b3f8d42912270993f986dbc4bb34cf27f951e34a1e453913 ${MODEL_URL}/vocabulary.txt /models/faster-whisper-small/vocabulary.txt
COPY --from=build /opt/venv /opt/venv
COPY plugins/asr-extractor/extractor.py plugins/asr-extractor/worker.py /app/
RUN chmod -R a+rX,a-w /models /app
ENV PATH=/opt/venv/bin:$PATH \
    THUREON_ASR_MODEL=/models/faster-whisper-small \
    TMPDIR=/tmp \
    PYTHONDONTWRITEBYTECODE=1 \
    HF_HUB_OFFLINE=1 \
    OMP_NUM_THREADS=2
USER 65532:65532
EXPOSE 50073
ENTRYPOINT ["python3", "/app/extractor.py", "0.0.0.0:50073"]
