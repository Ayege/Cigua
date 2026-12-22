# Cigua detector plugin: OWASP Coraza + CRS. Build from the repo root:
#   docker build -f plugins/coraza-detector/Dockerfile -t cigua-coraza:dev .
FROM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-trimpath
COPY . .
RUN cd plugins/coraza-detector && go build -tags no_fs_access -ldflags "-s -w" -o /out/coraza-detector .
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/coraza-detector /usr/local/bin/coraza-detector
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/coraza-detector", "-listen", "0.0.0.0:50061"]
