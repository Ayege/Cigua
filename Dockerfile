# syntax=docker/dockerfile:1
# Cigua images. Build: docker build --target cigua -t cigua:dev .
#                        docker build --target worker  -t cigua-worker:dev .
FROM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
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
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS cigua
COPY --from=build /out/cigua /out/cigua-guard /out/cigua-operator /out/cigua-broker /out/cigua-agent-config-scanner /usr/local/bin/
# Published Bench scorecards for the console's coverage view (ADR-0025) and
# coverage ratings (`cigua coverage`, the operator's policy review).
COPY bench/scorecards /usr/share/cigua/scorecards
# The plugin index: which ids each plugin covers, for coverage ratings.
COPY plugins/index.yaml /usr/share/cigua/plugins/index.yaml
# Bench suites for scheduled quality checks (`cigua bench check`, ADR-0035).
COPY bench/datasets /usr/share/cigua/datasets
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/cigua"]

# CLI for a scan of a mounted directory: the same cigua with both reference
# scanners beside it, and Python for the pickle scanner (the distroless image
# above has no Python, so it cannot scan model files). Non-root; the working
# directory is /work, where the repository to scan is mounted:
#   docker run --rm -v "$PWD:/work" cigua-cli:dev scan .
#   docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" cigua-cli:dev ci .
# (ci writes cigua.sarif into /work: on Linux the mounted folder is the
# caller's, so the run takes the caller's user; scan writes nothing.)
FROM python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534 AS cli
RUN useradd -u 65532 -M -s /usr/sbin/nologin cigua && mkdir /work && chown 65532:65532 /work
COPY --from=build /out/cigua /out/cigua-agent-config-scanner /usr/local/bin/
COPY plugins/pickle-scanner/scanner.py /usr/local/bin/cigua-pickle-scanner
RUN chmod 0755 /usr/local/bin/cigua-pickle-scanner
COPY bench/scorecards /usr/share/cigua/scorecards
COPY plugins/index.yaml /usr/share/cigua/plugins/index.yaml
COPY bench/datasets /usr/share/cigua/datasets
WORKDIR /work
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/cigua"]

# Worker: CloudEvents scan worker bundling the reference scanners (Python for
# the pickle scanner). Upstream scanners run as their own plugin images.
FROM python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534 AS worker
RUN useradd -u 65532 -M -s /usr/sbin/nologin cigua
COPY --from=build /out/cigua-worker /out/cigua /out/cigua-agent-config-scanner /usr/local/bin/
COPY plugins/pickle-scanner/scanner.py /usr/local/bin/cigua-pickle-scanner
RUN chmod 0755 /usr/local/bin/cigua-pickle-scanner
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/cigua-worker"]
