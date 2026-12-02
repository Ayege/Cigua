# Thureon developer targets. `make ci` runs exactly what CI runs.
GO      ?= go
VERSION ?= 0.0.0-dev
LDFLAGS := -X main.version=$(VERSION)

.PHONY: all build test vet lint arch-lint maturity-gate fmt ci clean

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

clean:
	rm -rf bin
