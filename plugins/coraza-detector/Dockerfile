# Thureon detector plugin: OWASP Coraza + CRS. Build from the repo root:
#   docker build -f plugins/coraza-detector/Dockerfile -t thureon-coraza:dev .
ARG GO_VERSION=1.27.4
FROM golang:${GO_VERSION} AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-trimpath
COPY . .
RUN cd plugins/coraza-detector && go build -tags no_fs_access -ldflags "-s -w" -o /out/coraza-detector .
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/coraza-detector /usr/local/bin/coraza-detector
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/coraza-detector", "-listen", "0.0.0.0:50061"]
