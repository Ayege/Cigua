# syntax=docker/dockerfile:1.7
# Cigua Extractor plugin: ocr-extractor (Phase 15.6, ADR-0014).
# Tesseract 5 (Apache-2.0), Pillow (MIT-CMU), pypdfium2 (Apache-2.0/BSD-3).
#
# Build from the repository root:
#   docker build -f plugins/ocr-extractor/Dockerfile -t cigua-ocr-extractor .
# Run with no network, a read-only root and a writable /tmp:
#   docker run --rm --network none --read-only --tmpfs /tmp:size=512m \
#     --memory 2g --pids-limit 256 -p 127.0.0.1:50072:50072 cigua-ocr-extractor
# Add --pdf (or CIGUA_OCR_PDF=1) to also claim application/pdf (text-layer diff).
ARG PYTHON_IMAGE=python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.11.7@sha256:240fb85ab0f263ef12f492d8476aa3a2e4e1e333f7d67fbdd923d00a506a516a

FROM ${UV_IMAGE} AS uv

FROM ${PYTHON_IMAGE} AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_PROJECT_ENVIRONMENT=/opt/venv
WORKDIR /src/plugins/ocr-extractor
COPY sdk/python /src/sdk/python
COPY plugins/ocr-extractor/pyproject.toml plugins/ocr-extractor/uv.lock ./
RUN uv sync --frozen --no-dev --no-editable --python /usr/local/bin/python3

FROM ${PYTHON_IMAGE}
# Debian bookworm ships Tesseract 5.3 with the English model. Add
# tesseract-ocr-<lang> packages for more languages (CIGUA_OCR_LANGS).
# Versions pinned to the pinned base image's Debian release (ADR-0014
# amendment); bumped together with the base image digest.
ARG TESSERACT_VERSION=5.3.0-2
ARG TESSDATA_ENG_VERSION=1:4.1.0-2
RUN apt-get update \
 && apt-get install -y --no-install-recommends tesseract-ocr=${TESSERACT_VERSION} tesseract-ocr-eng=${TESSDATA_ENG_VERSION} \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -u 65532 -M -s /usr/sbin/nologin extractor
COPY --from=build /opt/venv /opt/venv
COPY plugins/ocr-extractor/extractor.py plugins/ocr-extractor/worker.py /app/
RUN chmod 0444 /app/*
ENV PATH=/opt/venv/bin:$PATH TMPDIR=/tmp PYTHONDONTWRITEBYTECODE=1 OMP_THREAD_LIMIT=1
USER 65532:65532
EXPOSE 50072
ENTRYPOINT ["python3", "/app/extractor.py", "0.0.0.0:50072"]
