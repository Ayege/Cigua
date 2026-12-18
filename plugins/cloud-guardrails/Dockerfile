# Cigua detector plugin (Tier D, ADR-0037): cloud guardrail APIs. Build from the repo root:
#   docker build -f plugins/cloud-guardrails/Dockerfile -t cigua-cloud-guardrails:dev .
ARG GO_VERSION=1.27.5
FROM golang:${GO_VERSION} AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-trimpath
COPY . .
RUN go build -ldflags "-s -w" -o /out/cloud-guardrails ./plugins/cloud-guardrails
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/cloud-guardrails /usr/local/bin/cloud-guardrails
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/cloud-guardrails", "-listen", "0.0.0.0:50071"]
