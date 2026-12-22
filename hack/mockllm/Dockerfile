# Test fixture image (not shipped): scriptable OpenAI-compatible endpoint.
FROM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
COPY go.mod go.sum ./
COPY hack/mockllm ./hack/mockllm
RUN go build -o /out/mockllm ./hack/mockllm
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/mockllm /mockllm
ENTRYPOINT ["/mockllm", "-listen", "0.0.0.0:8099"]
