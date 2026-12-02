# syntax=docker/dockerfile:1.7
# Cigua Extractor plugin: doc-extractor (Phase 15.5, ADR-0014).
# Apache Tika 3.4.0 (Apache-2.0) + pdfminer.six (MIT), sandboxed per SEC-02.
#
# Build from the repository root:
#   docker build -f plugins/doc-extractor/Dockerfile -t cigua-doc-extractor .
# Run with no network, a read-only root and a writable /tmp:
#   docker run --rm --network none --read-only --tmpfs /tmp:size=512m \
#     --memory 2g --pids-limit 256 -p 127.0.0.1:50071:50071 cigua-doc-extractor
ARG PYTHON_IMAGE=python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.11.7@sha256:240fb85ab0f263ef12f492d8476aa3a2e4e1e333f7d67fbdd923d00a506a516a

FROM ${UV_IMAGE} AS uv

FROM ${PYTHON_IMAGE} AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_PROJECT_ENVIRONMENT=/opt/venv
WORKDIR /src/plugins/doc-extractor
COPY sdk/python /src/sdk/python
COPY plugins/doc-extractor/pyproject.toml plugins/doc-extractor/uv.lock ./
RUN uv sync --frozen --no-dev --no-editable --python /usr/local/bin/python3

FROM ${PYTHON_IMAGE}
# Tika needs a JRE (11+). Nothing else is installed. The version is pinned to
# what the pinned base image's Debian release ships (ADR-0014 amendment);
# a Debian security update that removes it fails the build on purpose, and
# the pin is bumped with the base image digest.
ARG JRE_VERSION=17.0.21.1+2-1~deb12u1
RUN apt-get update \
 && apt-get install -y --no-install-recommends openjdk-17-jre-headless=${JRE_VERSION} \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -u 65532 -M -s /usr/sbin/nologin extractor
# Pinned Tika release, verified by checksum (SHA-512 published by Apache:
# 1ec5ae58...8d6638; SHA-256 of the same file below).
ADD --checksum=sha256:de82a92dd01db3019e6375d99621cf08eeaaa0734a5130b8baf1b7746a49be3d \
    https://archive.apache.org/dist/tika/3.4.0/tika-server-standard-3.4.0.jar /opt/tika/tika-server-standard.jar
COPY --from=build /opt/venv /opt/venv
COPY plugins/doc-extractor/extractor.py plugins/doc-extractor/worker.py plugins/doc-extractor/tika-config.xml /app/
RUN chmod 0444 /opt/tika/tika-server-standard.jar /app/*
ENV PATH=/opt/venv/bin:$PATH \
    CIGUA_TIKA_JAR=/opt/tika/tika-server-standard.jar \
    TMPDIR=/tmp \
    PYTHONDONTWRITEBYTECODE=1 \
    JAVA_TOOL_OPTIONS="-Djava.io.tmpdir=/tmp -Duser.home=/tmp"
USER 65532:65532
EXPOSE 50071
ENTRYPOINT ["python3", "/app/extractor.py", "0.0.0.0:50071"]
