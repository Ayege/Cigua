package main

import (
	"reflect"
	"strings"
	"testing"
)

const root = "/r"

// A small module: app imports domain; http imports app; the cli's tests
// import fakes, which imports ports, which imports domain; docs is apart.
var testPkgs = []pkg{
	{ImportPath: "m/core/domain", Dir: "/r/core/domain"},
	{ImportPath: "m/core/ports", Dir: "/r/core/ports", Deps: []string{"m/core/domain"}},
	{ImportPath: "m/core/ports/fakes", Dir: "/r/core/ports/fakes", Deps: []string{"m/core/ports", "m/core/domain"}},
	{ImportPath: "m/core/app", Dir: "/r/core/app", Deps: []string{"m/core/domain", "m/core/ports"}},
	{ImportPath: "m/adapters/http", Dir: "/r/adapters/http", Deps: []string{"m/core/app", "m/core/domain", "m/core/ports"}},
	{ImportPath: "m/cmd/cli", Dir: "/r/cmd/cli", XTestImports: []string{"m/core/ports/fakes"}},
	{ImportPath: "m/hack/docs", Dir: "/r/hack/docs"},
}

func TestBuildPackages(t *testing.T) {
	for _, tc := range []struct {
		name    string
		changed []string
		want    []string
	}{
		{"a leaf package and what imports it", []string{"adapters/http/server.go"}, []string{"m/adapters/http"}},
		{"its dependents, through imports", []string{"core/app/inspect.go"}, []string{"m/adapters/http", "m/core/app"}},
		{"its dependents, through a test's imports",
			[]string{"core/ports/ports.go"},
			[]string{"m/adapters/http", "m/cmd/cli", "m/core/app", "m/core/ports", "m/core/ports/fakes"}},
		{"a testdata file belongs to the package above it", []string{"core/app/testdata/x/case.json"}, []string{"m/adapters/http", "m/core/app"}},
		{"a file outside every package tests none", []string{"docs/architecture.md", "README.md"}, nil},
		{"two changes are joined", []string{"hack/docs/x.go", "adapters/http/a.go"}, []string{"m/adapters/http", "m/hack/docs"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := build(root, tc.changed, testPkgs, nil).packages; !reflect.DeepEqual(got, tc.want) {
				t.Errorf("packages = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestBuildLintsOnlyTheChangedPackages(t *testing.T) {
	p := build(root, []string{"core/domain/finding.go"}, testPkgs, nil)
	if !reflect.DeepEqual(p.lint, []string{"core/domain"}) {
		t.Errorf("lint = %q, want the changed package only", p.lint)
	}
	if len(p.packages) != 6 {
		t.Errorf("%d packages to test, want the 6 that reach core/domain", len(p.packages))
	}
}

func TestBuildRunsEverythingForASharedFile(t *testing.T) {
	for _, f := range []string{"go.mod", "go.sum", "Makefile", ".golangci.yml"} {
		p := build(root, []string{f}, testPkgs, nil)
		if !p.all {
			t.Errorf("%s did not ask for the whole suite", f)
		}
		got := p.steps("lint", nil)
		if len(got) != 2 || strings.Join(got[0].argv, " ") != "make ci" || strings.Join(got[1].argv, " ") != "make lint" {
			t.Errorf("%s: steps = %v, want make ci and make lint", f, got)
		}
	}
}

func TestBuildNestedModule(t *testing.T) {
	p := build(root, []string{"plugins/coraza/rules.go", "core/app/a.go"}, testPkgs, []string{"plugins/coraza"})
	if !reflect.DeepEqual(p.modules, []string{"plugins/coraza"}) {
		t.Errorf("modules = %q", p.modules)
	}
	var inModule bool
	for _, s := range p.steps("", nil) {
		inModule = inModule || s.dir == "plugins/coraza" && strings.Join(s.argv, " ") == "go test -race -timeout 20m ./..."
	}
	if !inModule {
		t.Error("the nested module's tests are not run in its directory")
	}
}

func TestBuildRules(t *testing.T) {
	has := func(p plan, cmd string) bool {
		for _, s := range p.steps("", []string{"hack/chart-a-test.sh"}) {
			if strings.Join(s.argv, " ") == cmd {
				return true
			}
		}
		return false
	}
	for _, tc := range []struct{ file, cmd string }{
		{"docs/backlog.md", "make backlog-check"},
		{"policies/rego/cigua/runtime.rego", "make policy-test"},
		{"actions/install-cigua.sh", "make actions-test"},
		{".github/workflows/ci.yml", "make actions-test"},
		{"hack/ci-changes.sh", "make actions-test"},
		{"hack/lib/e2e.sh", "make actions-test"},
		{"hack/e2e/siem-k8s.sh", "make actions-test"},
		{"hack/e2e/phase3-admission.sh", "make actions-test"},
		{"hack/e2e/streaming.sh", "make actions-test"},
		{"deploy/helm/cigua/values.yaml", "hack/chart-a-test.sh"},
		{"deploy/helm/cigua/values.yaml", "make reference-check sdk-check"},
		{"deploy/helm/cigua/Chart.yaml", "make maturity-gate"},
		{"sdk/python/src/cigua_sdk/x.py", "uv run --extra dev pytest -q tests"},
		{"plugins/pickle-scanner/scanner.py", "python3 -m unittest plugins/pickle-scanner/test_scanner.py"},
		{"hack/bench/fetch-datasets.sh", "python3 -m unittest hack/bench/test_dataset_rows.py"},
		{"hack/bench/dataset_rows.py", "python3 -m unittest hack/bench/test_dataset_rows.py"},
		{"hack/bench/split_suite.py", "python3 -m unittest hack/bench/test_split_suite.py"},
		{"hack/bench/content_split.py", "uv run --no-project --with pyyaml==6.0.3 python -m unittest hack/bench/test_content_split.py"},
		{"hack/bench/pypi_files.py", "python3 -m unittest hack/bench/test_programs.py"},
		{"hack/bench/program_calls.py", "python3 -m unittest hack/bench/test_programs.py"},
		{"hack/eval/flow-release/run.py", "python3 -m unittest hack/eval/flow-release/test_harness.py"},
		{"hack/bench/program_calls.py", "python3 -m unittest hack/bench/test_pinned_files.py"},
		{"hack/bench/nuclei-cmdi.txt", "python3 -m unittest hack/bench/test_pinned_files.py"},
		{"bench/reports/2026-12-22-malskillbench-b669.md", "go run ./hack/benchcharts -check"},
		{"docs/assets/charts/wild-skills-set-1.svg", "go run ./hack/benchcharts -check"},
		{"catalog/detections.yaml", "make docs-test"},
		{"docs/guides/01-getting-started.md", "make docs-test"},
		{"hack/docs/guides/lib.sh", "make docs-test"},
		{"cmd/cigua/wire_coverage.go", "make docs-test"},
		{"adapters/present/table/table.go", "make docs-test"},
		{"adapters/inbound/cli/cli.go", "make docs-test"},
		{"adapters/inbound/console/pages.go", "make docs-test"},
		{"examples/vulnerable-agent-repo/AGENTS.md", "make docs-test"},
		{"bench/scorecards/a.json", "make docs-test"},
		{"plugins/agent-config-scanner/main.go", "make docs-test"},
	} {
		if p := build(root, []string{tc.file}, testPkgs, nil); !has(p, tc.cmd) {
			t.Errorf("%s does not run %q", tc.file, tc.cmd)
		}
	}
	// A prefix is a path, not a string: docs/backlog.md.bak is another file.
	if p := build(root, []string{"docs/backlog.md.bak", "policiesX/a", "docs/guidesX/a.md", "catalogs/a"}, testPkgs, nil); len(p.rules) != 0 {
		t.Errorf("rules %v matched a file that only shares a prefix", p.rules)
	}
	// One rule runs once, however many of its files changed.
	p := build(root, []string{"policies/a.rego", "policies/b.rego"}, testPkgs, nil)
	if len(p.rules) != 1 {
		t.Errorf("%d rules for two files of one rule, want 1", len(p.rules))
	}
}

func TestStepsOrderAndLint(t *testing.T) {
	p := build(root, []string{"core/app/a.go"}, testPkgs, nil)
	var got []string
	for _, s := range p.steps("/r/bin/tools/golangci-lint", nil) {
		got = append(got, strings.Join(s.argv, " "))
	}
	want := []string{
		"go run ./hack/arch-lint",
		"go vet m/adapters/http m/core/app",
		"go test -race -timeout 20m m/adapters/http m/core/app",
		"/r/bin/tools/golangci-lint run ./core/app",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("steps = %q\nwant    %q", got, want)
	}
	if n := len(build(root, []string{"README.md"}, testPkgs, nil).steps("lint", nil)); n != 0 {
		t.Errorf("%d steps for a README change, want none", n)
	}
}
