# syntax=docker/dockerfile:1
# Cigua images. Build: docker build --target cigua -t cigua:dev .
#                        docker build --target worker  -t cigua-worker:dev .
ARG GO_VERSION=1.27.5
FROM golang:${GO_VERSION} AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-trimpath
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=0.0.0-dev
RUN mkdir -p /out && \
    go build -ldflags "-s -w -X main.version=${VERSION}" -o /out/cigua ./cmd/cigua && \
    go build -ldflags "-s -w -X main.version=${VERSION}" -o /out/cigua-guard ./cmd/cigua-guard && \
    go build -ldflags "-s -w" -o /out/cigua-operator ./cmd/cigua-operator && \
    go build -ldflags "-s -w -X main.version=${VERSION}" -o /out/cigua-broker ./cmd/cigua-broker && \
    go build -ldflags "-s -w -X main.version=${VERSION}" -o /out/cigua-worker ./cmd/cigua-worker && \
    go build -ldflags "-s -w" -o /out/cigua-agent-config-scanner ./plugins/agent-config-scanner

# CLI, runtime guard, operator and credential broker: static, distroless,
# non-root. The broker runs as its own Deployment (Phase 17.3).
FROM gcr.io/distroless/static-debian12:nonroot AS cigua
COPY --from=build /out/cigua /out/cigua-guard /out/cigua-operator /out/cigua-broker /out/cigua-agent-config-scanner /usr/local/bin/
# Published Bench scorecards for the console's coverage view (ADR-0025) and
# coverage ratings (`cigua coverage`, the operator's policy review, B308).
COPY bench/scorecards /usr/share/cigua/scorecards
# The plugin index: which ids each plugin covers, for coverage ratings.
COPY plugins/index.yaml /usr/share/cigua/plugins/index.yaml
# Bench suites for scheduled quality checks (`cigua bench check`, ADR-0035).
COPY bench/datasets /usr/share/cigua/datasets
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/cigua"]

# Worker: CloudEvents scan worker bundling the reference scanners (Python for
# the pickle scanner). Upstream scanners run as their own plugin images.
FROM python:3.13-slim AS worker
RUN useradd -u 65532 -M -s /usr/sbin/nologin cigua
COPY --from=build /out/cigua-worker /out/cigua /out/cigua-agent-config-scanner /usr/local/bin/
COPY plugins/pickle-scanner/scanner.py /usr/local/bin/cigua-pickle-scanner
RUN chmod 0755 /usr/local/bin/cigua-pickle-scanner
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/cigua-worker"]
