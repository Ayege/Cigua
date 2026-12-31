# Cigua developer targets. `make ci` runs exactly what CI runs.
GO      ?= go
VERSION ?= 0.0.0-dev
LDFLAGS := -X main.version=$(VERSION)

.PHONY: e2e-install generate sdk sdk-check reference reference-check proto-python proto-breaking crds all build build-fips test-fips test vet lint arch-lint maturity-gate backlog-check comment-lint test-changed fmt ci clean proto policy-test tools coverage fuzz fuzz-gate bench-gate perf-gate agentdojo-gate vuln docs-test docs-site docs-serve docs-i18n docs-deps plugin-deps plugin-images actions-test unicode-check test-fips-only

# Build tools are pinned: the generated-code check (make generate && git diff
# --exit-code), the contract gate and the linters must not change their verdict
# on the day a tool publishes a release. The generator versions are the ones
# named in the generated files. Raise them on purpose, in their own change.
BUF_VERSION                ?= v1.75.0
CONTROLLER_GEN_VERSION     ?= v0.23.0
GOLANGCI_LINT_VERSION      ?= v2.15.0
GOVULNCHECK_VERSION        ?= v1.10.0
PROTOC_GEN_GO_VERSION      ?= v1.36.12
PROTOC_GEN_GO_GRPC_VERSION ?= v1.6.2

# The toolchain go.mod names: its toolchain line, else its go line. `go
# install tool@version` picks a toolchain from the tool's own go.mod, and a
# golangci-lint built by an older Go refuses this module.
GO_TOOLCHAIN := $(or $(shell sed -n 's/^toolchain //p' go.mod),go$(shell sed -n 's/^go //p' go.mod))

all: ci

build:
	$(GO) build -ldflags "$(LDFLAGS)" -o bin/cigua ./cmd/cigua
	$(GO) build -ldflags "$(LDFLAGS)" -o bin/cigua-broker ./cmd/cigua-broker
	$(GO) build -o bin/toy-detector ./plugins/toy-detector
	$(GO) build -o bin/toy-extractor ./plugins/toy-extractor
	$(GO) build -o bin/cloud-guardrails ./plugins/cloud-guardrails
	$(GO) build -o bin/cigua-agent-config-scanner ./plugins/agent-config-scanner
	install -m 0755 plugins/pickle-scanner/scanner.py bin/cigua-pickle-scanner

# The plugin contract is v1-stable (docs/compatibility.md): no breaking
# change against the base branch.
BUF_AGAINST ?= .git\#branch=main
proto-breaking:
	@test -x bin/tools/buf || GOBIN=$(CURDIR)/bin/tools $(GO) install github.com/bufbuild/buf/cmd/buf@$(BUF_VERSION)
	bin/tools/buf breaking --against '$(BUF_AGAINST)'

# FIPS 140-3 (docs/compatibility.md#fips-140-3): binaries linked against the
# Go Cryptographic Module v1.0.0 (CMVP certified), fips140=on by default.
FIPS_MODULE ?= v1.0.0
build-fips:
	@for c in cigua cigua-guard cigua-operator cigua-worker cigua-broker; do \
	  GOFIPS140=$(FIPS_MODULE) $(GO) build -ldflags "$(LDFLAGS)" -o bin/fips/$$c ./cmd/$$c || exit 1; done

test-fips:
	GODEBUG=fips140=on $(GO) test -short ./...

# Strict mode: a non-approved algorithm (SHA-1, MD5, HMAC keys under 112
# bits) panics or fails instead of running.
test-fips-only:
	GODEBUG=fips140=only $(GO) test -short ./...

# TEST_PKGS: the packages `make test` runs, all of them by default. CI gives
# two lists that together are `./...`, one per runner (SLOW_TEST_PKG in ci.yml).
TEST_PKGS ?= ./...
test:
	$(GO) test -race -timeout 20m $(TEST_PKGS)

vet:
	$(GO) vet ./...

# The linter is rebuilt when it is missing, or was built from another version
# or by another toolchain than GO_TOOLCHAIN (`go version -m` reads both).
lint:
	@[ "$$($(GO) version -m bin/tools/golangci-lint 2>/dev/null | awk 'NR==1{t=$$2} $$1=="mod"{v=$$3} END{print t, v}')" = "$(GO_TOOLCHAIN) $(GOLANGCI_LINT_VERSION)" ] || \
		GOTOOLCHAIN=$(GO_TOOLCHAIN) GOBIN=$(CURDIR)/bin/tools $(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
	bin/tools/golangci-lint run ./...

arch-lint:
	$(GO) run ./hack/arch-lint

maturity-gate:
	$(GO) run ./hack/maturity-gate

# The backlog's format and intake rules (docs/backlog.md, "How this list
# works"): rated rows, no new low row, batches that name open rows only.
backlog-check:
	$(GO) run ./hack/backlog check

# Comments carry no project history: no backlog row number, and in Go and
# Python no date (hack/commentlint; -fix removes what is mechanical).
comment-lint:
	$(GO) run ./hack/commentlint

# The checks one change can break, and only those: the changed packages and
# every package that depends on them, plus the check that owns each changed
# path outside Go (hack/affected). BASE is what the change is compared with.
BASE ?= main
test-changed:
	$(GO) run ./hack/affected -base $(BASE)

fmt:
	gofmt -w .

ci: vet arch-lint maturity-gate backlog-check comment-lint fuzz-gate sdk-check reference-check actions-test build test

# The CI installer and templates in actions/ (POSIX sh, no network): the
# installer verifies what it installs, and each template runs it only when
# its SHA-256 equals the pinned one, so an installer edit that leaves a pin
# stale fails here instead of failing closed for users. The last line tests
# the release workflow's checks (hack/release-check.sh) and its shape, and runs
# them on this tree, so a version bump that leaves the examples in actions/
# behind fails here and not on the tag. hack/e2e-lib-test.sh runs the e2e
# scripts' shared helpers against stubs: no cluster is made. hack/compat-pins-test.sh
# holds the compat matrix's N versions to the pins they follow.
actions-test:
	sh actions/tests/install_test.sh
	sh actions/tests/templates_test.sh
	sh actions/tests/scan_test.sh
	sh hack/release-check-test.sh
	sh hack/intel-workflow-test.sh
	sh hack/skill-feed-workflow-test.sh
	sh hack/ci-changes-test.sh
	bash hack/fuzz-shard-test.sh
	bash hack/e2e-lib-test.sh
	sh hack/compat-pins-test.sh

tools:
	GOBIN=$(CURDIR)/bin/tools $(GO) install google.golang.org/protobuf/cmd/protoc-gen-go@$(PROTOC_GEN_GO_VERSION)
	GOBIN=$(CURDIR)/bin/tools $(GO) install google.golang.org/grpc/cmd/protoc-gen-go-grpc@$(PROTOC_GEN_GO_GRPC_VERSION)
	GOBIN=$(CURDIR)/bin/tools $(GO) install github.com/bufbuild/buf/cmd/buf@$(BUF_VERSION)

# Known-vulnerable dependencies reachable from Cigua's code (Go vulnerability
# database; build-time tool only, golang.org/x/vuln).
# Binary mode scans the shipped binaries' modules and symbols; source mode
# cannot type-check go1.27 standard-library code yet (golang.org/x/tools).
VULN_BINS = cigua cigua-guard cigua-operator cigua-worker cigua-broker
vuln:
	@test -x bin/tools/govulncheck || GOBIN=$(CURDIR)/bin/tools $(GO) install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)
	@mkdir -p bin/vuln
	@for b in $(VULN_BINS); do $(GO) build -o bin/vuln/$$b ./cmd/$$b || exit 1; done
	@for b in $(VULN_BINS); do echo "== $$b"; bin/tools/govulncheck -mode=binary bin/vuln/$$b || exit 1; done

# The descriptor set keeps the contract's comments, which the Go stubs drop:
# hack/refgen reads it for docs/reference/plugin-contract.md.
proto: tools
	bin/tools/buf lint
	bin/tools/buf generate
	bin/tools/buf build --exclude-imports --as-file-descriptor-set -o contracts/gen/descriptor-set.binpb

proto-python:
	uv run --with grpcio-tools==1.71.0 python -m grpc_tools.protoc -I contracts/proto --python_out=sdk/python/src --grpc_python_out=sdk/python/src --pyi_out=sdk/python/src contracts/proto/cigua/plugin/v1/plugin.proto

crds:
	@test -x bin/tools/controller-gen || GOBIN=$(CURDIR)/bin/tools $(GO) install sigs.k8s.io/controller-tools/cmd/controller-gen@$(CONTROLLER_GEN_VERSION)
	bin/tools/controller-gen object paths=./api/...
	bin/tools/controller-gen crd paths=./api/... output:crd:dir=deploy/helm/cigua/crds
	$(GO) run ./hack/crdversions deploy/helm/cigua/crds

# Scan API clients (Go, TypeScript, Python), generated from api/openapi.yaml
# by hack/sdkgen (standard library and sigs.k8s.io/yaml: nothing to install).
sdk:
	$(GO) run ./hack/sdkgen

# Fails when a generated client does not match api/openapi.yaml. It compares
# the generator's output with the files on disk, so it works on a dirty tree.
sdk-check:
	$(GO) run ./hack/sdkgen -check

# Reference pages in docs/reference/ (CLI, server flags, CRDs, detection
# catalog, Helm values, metrics, plugin contract), generated by hack/refgen from their single
# sources. It builds the binaries to read their flags (nothing to install).
reference:
	$(GO) run ./hack/refgen

# Fails when a reference page does not match its source (part of make ci).
reference-check:
	$(GO) run ./hack/refgen -check

# generate regenerates every derived file (Go stubs, deepcopy, CRDs, Scan API
# clients, reference pages).
generate: proto crds sdk reference

# Fails when core/app/unicode_tables.go is not what hack/unicodegen generates
# from the pinned Unicode data, whose SHA-256 digests the file records. It
# downloads the data from unicode.org, so it is not part of `make ci`; CI runs
# it as its own step. Regenerate with `go generate ./core/app`.
unicode-check:
	$(GO) run ./hack/unicodegen -check -out core/app/unicode_tables.go

# Rego unit tests and the rule-coverage ratchet (`cigua policy test
# --threshold`, docs/bench.md). Raise POLICY_COVER as coverage grows; never
# lower it.
POLICY_COVER ?= 94
policy-test:
	$(GO) run ./cmd/cigua policy test --threshold $(POLICY_COVER)

# Coverage ratchet (Phase 9). Raise the floors as coverage grows, never lower
# them; the targets are in hack/coverage-gate.sh. Core is measured over
# core/app, core/domain and core/ports only: the fakes in core/ports/fakes are
# test code, and counting them moved the figure.
COVER_CORE     ?= 92
COVER_ADAPTERS ?= 87
coverage:
	$(GO) test -coverpkg=./core/app/...,./core/domain/...,./core/ports -coverprofile=coverage.core.out ./core/...
	$(GO) test -coverpkg=./adapters/... -coverprofile=coverage.adapters.out ./adapters/...
	hack/coverage-gate.sh coverage.core.out $(COVER_CORE) core
	hack/coverage-gate.sh coverage.adapters.out $(COVER_ADAPTERS) adapters

# Short fuzzing pass over every parser of untrusted bytes (FUZZTIME per target).
FUZZTIME ?= 20s
fuzz:
	$(GO) test ./adapters/inbound/guard/ -run '^$$' -fuzz '^FuzzRequest$$' -fuzztime $(FUZZTIME)
	$(GO) test ./adapters/inbound/guard/ -run '^$$' -fuzz '^FuzzResponse$$' -fuzztime $(FUZZTIME)
	$(GO) test ./adapters/inbound/guard/ -run '^$$' -fuzz '^FuzzChatResults$$' -fuzztime $(FUZZTIME)
	$(GO) test ./adapters/inbound/guard/ -run '^$$' -fuzz '^FuzzToolDefinitions$$' -fuzztime $(FUZZTIME)
	$(GO) test ./adapters/outbound/attest/ -run '^$$' -fuzz '^FuzzDecode$$' -fuzztime $(FUZZTIME)
	$(GO) test ./core/domain/ -run '^$$' -fuzz '^FuzzShellRefuses$$' -fuzztime $(FUZZTIME)
	$(GO) test ./core/app/ -run '^$$' -fuzz '^FuzzNormalize$$' -fuzztime $(FUZZTIME)
	$(GO) test ./adapters/inbound/guard/ -run '^$$' -fuzz '^FuzzDecode$$' -fuzztime $(FUZZTIME)
	$(GO) test ./adapters/inbound/guard/ -run '^$$' -fuzz '^FuzzCanary$$' -fuzztime $(FUZZTIME)
	$(GO) test ./adapters/inbound/guard/ -run '^$$' -fuzz '^FuzzCanaryReply$$' -fuzztime $(FUZZTIME)
	$(GO) test ./adapters/inbound/guard/ -run '^$$' -fuzz '^FuzzEventStream$$' -fuzztime $(FUZZTIME)
	$(GO) test ./adapters/inbound/extproc/ -run '^$$' -fuzz '^FuzzXFCC$$' -fuzztime $(FUZZTIME)
	$(GO) test ./core/app/ -run '^$$' -fuzz '^FuzzDetectExfil$$' -fuzztime $(FUZZTIME)
	$(GO) test ./core/app/ -run '^$$' -fuzz '^FuzzParseInstalls$$' -fuzztime $(FUZZTIME)
	$(GO) test ./core/app/ -run '^$$' -fuzz '^FuzzDetectCodeSafety$$' -fuzztime $(FUZZTIME)
	$(GO) test ./core/app/ -run '^$$' -fuzz '^FuzzToolCallWrapped$$' -fuzztime $(FUZZTIME)
	$(GO) test ./core/app/ -run '^$$' -fuzz '^FuzzQuery$$' -fuzztime $(FUZZTIME)
	$(GO) test ./core/app/ -run '^$$' -fuzz '^FuzzFlowAssess$$' -fuzztime $(FUZZTIME)
	$(GO) test ./core/app/ -run '^$$' -fuzz '^FuzzDestinations$$' -fuzztime $(FUZZTIME)
	$(GO) test ./core/app/ -run '^$$' -fuzz '^FuzzDestinationsReadAsBefore$$' -fuzztime $(FUZZTIME)
	$(GO) test ./core/app/ -run '^$$' -fuzz '^FuzzEgressScope$$' -fuzztime $(FUZZTIME)
	$(GO) test ./core/app/ -run '^$$' -fuzz '^FuzzReadPrograms$$' -fuzztime $(FUZZTIME)
	$(GO) test ./plugins/agent-config-scanner/rules/ -run '^$$' -fuzz '^FuzzScanFile$$' -fuzztime $(FUZZTIME)
	$(GO) test ./plugins/agent-config-scanner/rules/ -run '^$$' -fuzz '^FuzzMayMatch$$' -fuzztime $(FUZZTIME)
	$(GO) test ./plugins/agent-config-scanner/rules/ -run '^$$' -fuzz '^FuzzSkillFlow$$' -fuzztime $(FUZZTIME)
	$(GO) test ./plugins/agent-config-scanner/rules/ -run '^$$' -fuzz '^FuzzFlowWrappers$$' -fuzztime $(FUZZTIME)
	$(GO) test ./plugins/agent-config-scanner/rules/ -run '^$$' -fuzz '^FuzzHookProgram$$' -fuzztime $(FUZZTIME)
	$(GO) test ./plugins/agent-config-scanner/rules/ -run '^$$' -fuzz '^FuzzInstructionFindings$$' -fuzztime $(FUZZTIME)
	$(GO) test ./plugins/agent-config-scanner/rules/ -run '^$$' -fuzz '^FuzzReline$$' -fuzztime $(FUZZTIME)
	$(GO) test ./adapters/outbound/inventory/ -run '^$$' -fuzz '^FuzzCustodianIngest$$' -fuzztime $(FUZZTIME)
	$(GO) test ./adapters/outbound/inventory/ -run '^$$' -fuzz '^FuzzAIBOM$$' -fuzztime $(FUZZTIME)
	$(GO) test ./adapters/outbound/inventory/ -run '^$$' -fuzz '^FuzzModelNames$$' -fuzztime $(FUZZTIME)
	$(GO) test ./adapters/present/kubescape/ -run '^$$' -fuzz '^FuzzImport$$' -fuzztime $(FUZZTIME)
	$(GO) test ./core/app/ -run '^$$' -fuzz '^FuzzStripJSONC$$' -fuzztime $(FUZZTIME)
	$(GO) test ./adapters/inbound/guard/ -run '^$$' -fuzz '^FuzzQueryCredential$$' -fuzztime $(FUZZTIME)
	$(GO) test ./adapters/inbound/guard/ -run '^$$' -fuzz '^FuzzUpload$$' -fuzztime $(FUZZTIME)
	$(GO) test ./adapters/inbound/guard/ -run '^$$' -fuzz '^FuzzDuplicateKeys$$' -fuzztime $(FUZZTIME)
	$(GO) test ./adapters/outbound/registries/ -run '^$$' -fuzz '^FuzzDecodeReplies$$' -fuzztime $(FUZZTIME)
	$(GO) test ./adapters/outbound/registries/ -run '^$$' -fuzz '^FuzzSafeRelPath$$' -fuzztime $(FUZZTIME)
	$(GO) test ./adapters/outbound/registries/ -run '^$$' -fuzz '^FuzzParseRef$$' -fuzztime $(FUZZTIME)
	$(GO) test ./adapters/outbound/registries/ -run '^$$' -fuzz '^FuzzUnpackTar$$' -fuzztime $(FUZZTIME)
	$(GO) test ./adapters/outbound/registries/ -run '^$$' -fuzz '^FuzzZstdLayer$$' -fuzztime $(FUZZTIME)
	$(GO) test ./adapters/inbound/events/ -run '^$$' -fuzz '^FuzzReceive$$' -fuzztime $(FUZZTIME)
	$(GO) test ./adapters/outbound/indicators/ -run '^$$' -fuzz '^FuzzParseFeed$$' -fuzztime $(FUZZTIME)
	$(GO) test ./plugins/cloud-guardrails/lang/ -run '^$$' -fuzz '^FuzzRead$$' -fuzztime $(FUZZTIME)
	cd plugins/coraza-detector && $(GO) test ./detector/ -run '^$$' -fuzz '^FuzzInjection$$' -fuzztime $(FUZZTIME)
	cd plugins/coraza-detector && $(GO) test ./detector/ -run '^$$' -fuzz '^FuzzStructure$$' -fuzztime $(FUZZTIME)
	cd plugins/coraza-detector && $(GO) test ./detector/ -run '^$$' -fuzz '^FuzzStatement$$' -fuzztime $(FUZZTIME)
	cd plugins/coraza-detector && $(GO) test ./detector/ -run '^$$' -fuzz '^FuzzMarkup$$' -fuzztime $(FUZZTIME)
	cd plugins/coraza-detector && $(GO) test ./detector/ -run '^$$' -fuzz '^FuzzReadsAsProgram$$' -fuzztime $(FUZZTIME)

# Every fuzz target must run in `make fuzz` (SEC-03): fails on one that does not.
fuzz-gate:
	hack/fuzz-gate.sh

# Cigua Bench regression gate: Coraza detector + built-in scanners (no model downloads).
bench-gate: build
	hack/bench/ci-gate.sh

# Performance gate for gRPC detector plugins and the guard's own overhead,
# as ratios to a bare gRPC call in the same run (hack/perfgate, docs/bench.md).
PERF_FLAGS ?=
perf-gate:
	$(GO) run ./hack/perfgate $(PERF_FLAGS)

# Model-free AgentDojo replay of flow control against its committed baseline
# (hack/eval/agentdojo/baseline.json). Needs uv; the first run fetches
# AgentDojo from PyPI. Nightly in e2e.yml.
agentdojo-gate:
	cd hack/eval/agentdojo && uv run python gate.py

# Runs every user guide in docs/guides end to end and checks the output each
# guide shows (hack/docs/guides).
docs-test: build
	$(GO) build -o bin/cigua-guard ./cmd/cigua-guard
	$(GO) build -o bin/mockllm ./hack/mockllm
	$(GO) build -o bin/mockmcp ./hack/mockmcp
	cd plugins/coraza-detector && $(GO) build -o ../../bin/coraza-detector .
	hack/docs/guides/run-all.sh

# Clean-machine install of this checkout: a GoReleaser snapshot, the real
# installer, fresh Debian and Alpine containers, the example repositories
# (hack/e2e/install-snapshot.sh). Needs docker; about 5 minutes the first time.
e2e-install:
	hack/e2e/install-snapshot.sh

# Builds the upstream scanner plugin images (modelscan, picklescan,
# betterleaks) for this machine's platform, tagged cigua-<name>:dev. The
# modelscan image installs TensorFlow and is over 1 GB. Publishing,
# signing and digest pins are the release workflow's job (plugins/index.yaml
# marks all three unpublished).
PLUGIN_IMAGES ?= modelscan picklescan betterleaks
plugin-images:
	for n in $(PLUGIN_IMAGES); do \
		docker build -f plugins/upstream-scanners/Dockerfile.$$n -t cigua-$$n:dev plugins/upstream-scanners || exit 1; \
	done

# Documentation site (MkDocs, ADR-0034): the pages are the Markdown in docs/.
# --strict fails on a broken link or anchor. Tools are pinned with hashes in
# hack/docs/site/requirements.txt and run in a throwaway env by uv.
DOCS_RUN = NO_MKDOCS_2_WARNING=1 uv run --no-project --with-requirements hack/docs/site/requirements.txt
docs-site:
	python3 hack/docs/site/i18n.py check
	hack/docs/site/fetch-mermaid.sh
	$(DOCS_RUN) mkdocs build --strict

docs-serve:
	hack/docs/site/fetch-mermaid.sh
	$(DOCS_RUN) mkdocs serve --strict -a 127.0.0.1:8000

# Translated pages (ADR-0101): which are current, behind their English source
# or missing. After translating a page: python3 hack/docs/site/i18n.py finish <file>
docs-i18n:
	python3 hack/docs/site/i18n.py status

# Re-pin the site tools after editing hack/docs/site/requirements.in.
docs-deps:
	uv pip compile hack/docs/site/requirements.in --generate-hashes --python-version 3.12 --universal -q -o hack/docs/site/requirements.txt --custom-compile-command "make docs-deps"

# Re-pin the Python plugin images after editing a requirements.in: every
# package, transitive ones too, with its hashes (`pip install --require-hashes`
# in the Dockerfile). The Python version is the one of the image's base.
plugin-deps:
	cd plugins/garak-scanner && uv pip compile requirements.in --generate-hashes --python-version 3.12 --universal -q -o requirements.txt --custom-compile-command "make plugin-deps"
	cd plugins/upstream-scanners/modelscan && uv pip compile requirements.in --generate-hashes --python-version 3.12 --universal -q -o requirements.txt --custom-compile-command "make plugin-deps"
	cd plugins/upstream-scanners/picklescan && uv pip compile requirements.in --generate-hashes --python-version 3.13 --universal -q -o requirements.txt --custom-compile-command "make plugin-deps"

clean:
	rm -rf bin
