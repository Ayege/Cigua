# Thureon developer targets. `make ci` runs exactly what CI runs.
GO      ?= go
VERSION ?= 0.0.0-dev
LDFLAGS := -X main.version=$(VERSION)

.PHONY: all build test vet lint arch-lint maturity-gate fmt ci clean proto policy-test tools

all: ci

build:
	$(GO) build -ldflags "$(LDFLAGS)" -o bin/thureon ./cmd/thureon

test:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

lint:
	golangci-lint run ./...

arch-lint:
	$(GO) run ./hack/arch-lint

maturity-gate:
	$(GO) run ./hack/maturity-gate

fmt:
	gofmt -w .

ci: vet arch-lint maturity-gate test build

tools:
	GOBIN=$(CURDIR)/bin/tools $(GO) install google.golang.org/protobuf/cmd/protoc-gen-go@latest
	GOBIN=$(CURDIR)/bin/tools $(GO) install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest
	GOBIN=$(CURDIR)/bin/tools $(GO) install github.com/bufbuild/buf/cmd/buf@latest

proto: tools
	bin/tools/buf lint
	bin/tools/buf generate

policy-test:
	$(GO) test ./adapters/outbound/opa/ -run TestBundleUnitTests -v

clean:
	rm -rf bin
