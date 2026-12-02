# Thureon developer targets. `make ci` runs exactly what CI runs.
GO      ?= go
VERSION ?= 0.0.0-dev
LDFLAGS := -X main.version=$(VERSION)

.PHONY: generate proto-python crds all build test vet lint arch-lint maturity-gate fmt ci clean proto policy-test tools

all: ci

build:
	$(GO) build -ldflags "$(LDFLAGS)" -o bin/thureon ./cmd/thureon
	$(GO) build -o bin/toy-detector ./plugins/toy-detector
	$(GO) build -o bin/thureon-agent-config-scanner ./plugins/agent-config-scanner
	install -m 0755 plugins/pickle-scanner/scanner.py bin/thureon-pickle-scanner

test:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

lint:
	@test -x bin/tools/golangci-lint || GOBIN=$(CURDIR)/bin/tools $(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest
	bin/tools/golangci-lint run ./...

arch-lint:
	$(GO) run ./hack/arch-lint

maturity-gate:
	$(GO) run ./hack/maturity-gate

fmt:
	gofmt -w .

ci: vet arch-lint maturity-gate build test

tools:
	GOBIN=$(CURDIR)/bin/tools $(GO) install google.golang.org/protobuf/cmd/protoc-gen-go@latest
	GOBIN=$(CURDIR)/bin/tools $(GO) install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest
	GOBIN=$(CURDIR)/bin/tools $(GO) install github.com/bufbuild/buf/cmd/buf@latest

proto: tools
	bin/tools/buf lint
	bin/tools/buf generate

proto-python:
	uv run --with grpcio-tools==1.71.0 python -m grpc_tools.protoc -I contracts/proto --python_out=sdk/python/src --grpc_python_out=sdk/python/src --pyi_out=sdk/python/src contracts/proto/thureon/plugin/v1/plugin.proto

crds:
	@test -x bin/tools/controller-gen || GOBIN=$(CURDIR)/bin/tools $(GO) install sigs.k8s.io/controller-tools/cmd/controller-gen@latest
	bin/tools/controller-gen object paths=./api/...
	bin/tools/controller-gen crd paths=./api/... output:crd:dir=deploy/helm/thureon/crds

# generate regenerates every derived file (Go stubs, deepcopy, CRDs).
generate: proto crds

policy-test:
	$(GO) test ./adapters/outbound/opa/ -run TestBundleUnitTests -v

clean:
	rm -rf bin
