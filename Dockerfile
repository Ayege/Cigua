# syntax=docker/dockerfile:1
# Thureon images. Build: docker build --target thureon -t thureon:dev .
#                        docker build --target worker  -t thureon-worker:dev .
ARG GO_VERSION=1.27.4
FROM golang:${GO_VERSION} AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-trimpath
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=0.0.0-dev
RUN mkdir -p /out && \
    go build -ldflags "-s -w -X main.version=${VERSION}" -o /out/thureon ./cmd/thureon && \
    go build -ldflags "-s -w -X main.version=${VERSION}" -o /out/thureon-guard ./cmd/thureon-guard && \
    go build -ldflags "-s -w" -o /out/thureon-operator ./cmd/thureon-operator && \
    go build -ldflags "-s -w -X main.version=${VERSION}" -o /out/thureon-broker ./cmd/thureon-broker && \
    go build -ldflags "-s -w -X main.version=${VERSION}" -o /out/thureon-worker ./cmd/thureon-worker && \
    go build -ldflags "-s -w" -o /out/thureon-agent-config-scanner ./plugins/agent-config-scanner

# CLI, runtime guard, operator and credential broker: static, distroless,
# non-root. The broker runs as its own Deployment (Phase 17.3).
FROM gcr.io/distroless/static-debian12:nonroot AS thureon
COPY --from=build /out/thureon /out/thureon-guard /out/thureon-operator /out/thureon-broker /out/thureon-agent-config-scanner /usr/local/bin/
# Published Bench scorecards for the console's coverage view (ADR-0025).
COPY bench/scorecards /usr/share/thureon/scorecards
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/thureon"]

# Worker: CloudEvents scan worker bundling the reference scanners (Python for
# the pickle scanner). Upstream scanners run as their own plugin images.
FROM python:3.13-slim AS worker
RUN useradd -u 65532 -M -s /usr/sbin/nologin thureon
COPY --from=build /out/thureon-worker /out/thureon /out/thureon-agent-config-scanner /usr/local/bin/
COPY plugins/pickle-scanner/scanner.py /usr/local/bin/thureon-pickle-scanner
RUN chmod 0755 /usr/local/bin/thureon-pickle-scanner
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/thureon-worker"]
