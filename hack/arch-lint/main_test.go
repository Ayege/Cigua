package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

func TestForbidden(t *testing.T) {
	domain := []string{"core/domain"}
	app := []string{"core/domain", "core/ports", "core/app"}
	tests := []struct {
		name   string
		path   string
		allow  []string
		wantOK bool
	}{
		{"stdlib", "context", domain, true},
		{"stdlib nested", "encoding/json", domain, true},
		{"self", modulePath + "/core/domain", domain, true},
		{"domain imports ports", modulePath + "/core/ports", domain, false},
		{"app imports fakes", modulePath + "/core/ports/fakes", app, true},
		{"app imports adapter", modulePath + "/adapters/outbound/opa", app, false},
		{"prefix is not a package boundary", modulePath + "/core/domainx", domain, false},
		{"third party", "k8s.io/api/core/v1", app, false},
		{"grpc", "google.golang.org/grpc", app, false},
		{"cgo", "C", domain, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := forbidden(tt.path, tt.allow) == ""
			if got != tt.wantOK {
				t.Fatalf("forbidden(%q) ok=%v, want %v", tt.path, got, tt.wantOK)
			}
		})
	}
}

func TestCheck(t *testing.T) {
	root := t.TempDir()
	write := func(rel, src string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("core/domain/ok.go", "package domain\nimport \"time\"\nvar _ = time.Now\n")
	write("core/app/bad.go", "package app\nimport _ \"k8s.io/client-go/kubernetes\"\n")
	write("core/ports/bad.go", "package ports\nimport _ \""+modulePath+"/core/app\"\n")
	write("core/domain/testdata/ignored.go", "package x\nimport _ \"k8s.io/api\"\n")

	got, err := check(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d violations, want 2: %v", len(got), got)
	}
	if !strings.Contains(got[0], "core/app/bad.go") || !strings.Contains(got[1], "core/ports/bad.go") {
		t.Errorf("unexpected violations: %v", got)
	}
}

func TestCheckLabels(t *testing.T) {
	root := t.TempDir()
	write := func(rel, src string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	app, domain := strconv.Quote(modulePath+"/core/app"), strconv.Quote(modulePath+"/core/domain")
	// Reports facts and mentions app.ProvenanceOf in a comment only: clean.
	write("adapters/inbound/guard/ok.go", "package guard\nimport "+domain+"\n// app.ProvenanceOf decides.\nvar _ = domain.OriginModel\n")
	write("adapters/inbound/httpapi/bad.go", "package httpapi\nimport "+app+"\nvar _ = app.ProvenanceOf\n")
	write("adapters/present/x/alias.go", "package x\nimport d "+domain+"\nvar _ d.Provenance = d.ProvUntrusted\n")
	write("adapters/inbound/proxy/store.go", "package proxy\nimport _ \""+modulePath+"/adapters/outbound/flowstore\"\n")
	write("adapters/inbound/dot/dot.go", "package dot\nimport . "+domain+"\nvar _ = ProvUntrusted\n")
	write("adapters/inbound/guard/guard_test.go", "package guard\nimport "+domain+"\nvar _ = domain.ProvUntrusted\n")
	write("adapters/outbound/flowstore/ok.go", "package flowstore\nimport "+domain+"\nvar _ = domain.LabelUntrusted\n")

	got, err := checkLabels(root, token.NewFileSet())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"adapters/inbound/dot/dot.go: dot-imports",
		"adapters/inbound/httpapi/bad.go:3: names app.ProvenanceOf",
		"adapters/inbound/proxy/store.go: imports",
		"adapters/present/x/alias.go:3: names d.ProvUntrusted", // "U" sorts before "e"
		"adapters/present/x/alias.go:3: names d.Provenance",
	}
	sort.Strings(got)
	if len(got) != len(want) {
		t.Fatalf("got %d violations, want %d:\n%s", len(got), len(want), strings.Join(got, "\n"))
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			t.Errorf("violation %d = %q, want prefix %q", i, got[i], want[i])
		}
	}
}

// Only test files, and the test helpers themselves, import the test
// helpers (core/ports/fakes, credtest, the store contract tests).
func TestCheckTestHelpers(t *testing.T) {
	root := t.TempDir()
	write := func(rel, src string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	fakes, cred := strconv.Quote(modulePath+"/core/ports/fakes"), strconv.Quote(modulePath+"/adapters/outbound/credentials/credtest")
	write("core/app/uses.go", "package app\nimport _ "+fakes+"\n")
	write("cmd/cigua/wire.go", "package main\nimport c "+cred+"\nvar _ = c.X\n")
	write("core/app/uses_test.go", "package app\nimport _ "+fakes+"\n")
	write("adapters/outbound/flowstore/flowstoretest/contract.go", "package flowstoretest\nimport _ "+fakes+"\n")
	write("adapters/outbound/attest/model.go", "package attest\nimport _ \""+modulePath+"/core/domain\"\n")
	write(".claude/worktrees/x/core/app/bad.go", "package app\nimport _ "+fakes+"\n")
	write("core/app/testdata/bad.go", "package app\nimport _ "+fakes+"\n")

	got, err := check(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"cmd/cigua/wire.go: imports " + cred + ": a test helper",
		"core/app/uses.go: imports " + fakes + ": a test helper",
	}
	if len(got) != len(want) {
		t.Fatalf("got %d violations, want %d:\n%s", len(got), len(want), strings.Join(got, "\n"))
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			t.Errorf("violation %d = %q, want prefix %q", i, got[i], want[i])
		}
	}
}

// A package under internal/ imports the standard library and itself, and
// nothing else; internal/wiring, the shared composition root, is exempt.
func TestCheckInternal(t *testing.T) {
	root := t.TempDir()
	write := func(rel, src string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	imports := func(rel, pkg, path string) {
		write(rel, "package "+pkg+"\nimport _ "+strconv.Quote(path)+"\n")
	}
	imports("internal/commalist/ok.go", "commalist", "strings")
	imports("internal/commalist/x_test.go", "commalist_test", modulePath+"/internal/commalist")
	imports("internal/wiring/ok.go", "wiring", modulePath+"/adapters/outbound/opa")
	imports("internal/wiring/sub/ok.go", "sub", "google.golang.org/grpc")
	imports("internal/x/testdata/ignored.go", "x", modulePath+"/core/domain")
	imports("hack/internal/x/ok.go", "x", modulePath+"/core/domain")
	imports("internal/top.go", "internal", modulePath+"/core/domain")
	imports("internal/atomicfile/bad.go", "atomicfile", modulePath+"/core/domain")
	imports("internal/commalist/bad_test.go", "commalist", modulePath+"/adapters/outbound/opa")
	imports("internal/keyfile/bad.go", "keyfile", modulePath+"/internal/commalist")
	imports("internal/keyfile/sub/bad.go", "sub", modulePath+"/internal/keyfile")
	imports("internal/prefix/bad.go", "prefix", modulePath+"/internal/prefixed")
	imports("internal/wiringx/bad.go", "wiringx", "google.golang.org/grpc")
	imports("internal/x/wiring/bad.go", "wiring", modulePath)
	imports("internal/x/cgo.go", "x", "C")

	got, err := check(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"internal/atomicfile/bad.go: imports",
		"internal/commalist/bad_test.go: imports",
		"internal/keyfile/bad.go: imports",
		"internal/keyfile/sub/bad.go: imports",
		"internal/prefix/bad.go: imports",
		"internal/top.go: imports",
		"internal/wiringx/bad.go: imports",
		"internal/x/cgo.go: imports",
		"internal/x/wiring/bad.go: imports",
	}
	if len(got) != len(want) {
		t.Fatalf("got %d violations, want %d:\n%s", len(got), len(want), strings.Join(got, "\n"))
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			t.Errorf("violation %d = %q, want prefix %q", i, got[i], want[i])
		}
	}
}

// TestDepguardMirrorsInternal: .golangci.yml's internal-stdlib-only rule
// covers the module's internal/ and exempts what arch-lint exempts.
func TestDepguardMirrorsInternal(t *testing.T) {
	rule, ok := depguardRules(t)["internal-stdlib-only"]
	if !ok {
		t.Fatal(".golangci.yml has no depguard rule internal-stdlib-only")
	}
	if rule.ListMode != "strict" || !slices.Equal(rule.Allow, []string{"$gostd"}) || len(rule.Deny) != 0 {
		t.Errorf("internal-stdlib-only: list-mode %q, allow %v, deny %v: want strict, the standard library only", rule.ListMode, rule.Allow, rule.Deny)
	}
	want := []string{"${base-path}/" + internalDir + "/**", "!${base-path}/" + wiringDir + "/**", "!$test"}
	if !slices.Equal(rule.Files, want) {
		t.Errorf("internal-stdlib-only files %v, want %v", rule.Files, want)
	}
}

// TestTestHelpersExist fails when a listed test helper is moved or renamed,
// so the rule cannot silently stop matching.
func TestTestHelpersExist(t *testing.T) {
	for _, h := range testHelpers {
		if m, _ := filepath.Glob(filepath.Join("..", "..", filepath.FromSlash(h), "*.go")); len(m) == 0 {
			t.Errorf("testHelpers lists %s, which holds no Go file", h)
		}
	}
}

type depguardRule struct {
	ListMode string   `json:"list-mode"`
	Files    []string `json:"files"`
	Allow    []string `json:"allow"`
	Deny     []struct {
		Pkg string `json:"pkg"`
	} `json:"deny"`
}

// depguardRules reads the depguard rules of the repository's .golangci.yml.
func depguardRules(t *testing.T) map[string]depguardRule {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", ".golangci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Linters struct {
			Settings struct {
				Depguard struct {
					Rules map[string]depguardRule `json:"rules"`
				} `json:"depguard"`
			} `json:"settings"`
		} `json:"linters"`
	}
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg.Linters.Settings.Depguard.Rules
}

// TestDepguardMirrorsTestHelpers: the no-test-helpers rule in .golangci.yml
// denies exactly testHelpers and exempts the files of each, so a helper
// added to one list and not the other fails here.
func TestDepguardMirrorsTestHelpers(t *testing.T) {
	rule, ok := depguardRules(t)["no-test-helpers"]
	if !ok {
		t.Fatal(".golangci.yml has no depguard rule no-test-helpers")
	}
	var denied []string
	for _, d := range rule.Deny {
		denied = append(denied, strings.TrimPrefix(d.Pkg, modulePath+"/"))
	}
	slices.Sort(denied)
	if want := slices.Sorted(slices.Values(testHelpers)); !slices.Equal(denied, want) {
		t.Errorf("no-test-helpers denies %v, testHelpers lists %v", denied, want)
	}
	for _, h := range testHelpers {
		if !slices.ContainsFunc(rule.Files, func(f string) bool {
			g, ok := strings.CutPrefix(f, "!**/")
			g = strings.TrimSuffix(g, "/**")
			return ok && (h == g || strings.HasSuffix(h, "/"+g))
		}) {
			t.Errorf("no-test-helpers does not exempt the files of %s (!**/.../**)", h)
		}
	}
}

// TestLabelRuleNamesExist fails when a watched identifier is renamed in the
// core, so the labeling rule cannot silently stop matching.
func TestLabelRuleNamesExist(t *testing.T) {
	for pkg, names := range labelRule.names {
		dir := filepath.Join("..", "..", filepath.FromSlash(pkg))
		declared := map[string]bool{}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		fset := token.NewFileSet()
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range f.Decls {
				switch d := d.(type) {
				case *ast.FuncDecl:
					if d.Recv == nil {
						declared[d.Name.Name] = true
					}
				case *ast.GenDecl:
					for _, s := range d.Specs {
						switch s := s.(type) {
						case *ast.TypeSpec:
							declared[s.Name.Name] = true
						case *ast.ValueSpec:
							for _, n := range s.Names {
								declared[n.Name] = true
							}
						}
					}
				}
			}
		}
		for _, n := range names {
			if !declared[n] {
				t.Errorf("labelRule names %s.%s, which %s no longer declares", path.Base(pkg), n, pkg)
			}
		}
	}
}

func TestRepositoryIsClean(t *testing.T) {
	got, err := check(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) > 0 {
		t.Fatalf("repository violates the dependency rule:\n%s", strings.Join(got, "\n"))
	}
}
