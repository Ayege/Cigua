# Test fixture image (not shipped): scriptable OpenAI-compatible endpoint.
ARG GO_VERSION=1.27.5
FROM golang:${GO_VERSION} AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
COPY go.mod go.sum ./
COPY hack/mockllm ./hack/mockllm
RUN go build -o /out/mockllm ./hack/mockllm
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/mockllm /mockllm
ENTRYPOINT ["/mockllm", "-listen", "0.0.0.0:8099"]
