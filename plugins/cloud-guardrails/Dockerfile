# Cigua detector plugin (Tier D, ADR-0037): cloud guardrail APIs. Build from the repo root:
#   docker build -f plugins/cloud-guardrails/Dockerfile -t cigua-cloud-guardrails:dev .
FROM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-trimpath
COPY . .
RUN go build -ldflags "-s -w" -o /out/cloud-guardrails ./plugins/cloud-guardrails
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/cloud-guardrails /usr/local/bin/cloud-guardrails
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/cloud-guardrails", "-listen", "0.0.0.0:50071"]
