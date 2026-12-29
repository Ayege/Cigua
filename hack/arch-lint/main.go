// Command arch-lint enforces the Clean Architecture dependency rule from
// ADR-0003: imports inside core/ point inward only.
//
//	core/domain -> stdlib
//	core/ports  -> stdlib, core/domain
//	core/app    -> stdlib, core/domain, core/ports
//
// A package under internal/ other than wiring, the shared composition root,
// imports the standard library and no other package of this module, so any
// adapter, presenter or binary can use it without a cycle (ADR-0003).
//
// It also keeps provenance labeling in the core (ADR-0016):
// inbound adapters and presenters report facts and never name
// the labeling API, the label types or the flow store. And it keeps the test
// helpers out of production code: only test files, and the helpers
// themselves, import them (ADR-0003).
//
// It complements the golangci-lint depguard rules so the check also runs
// without golangci-lint installed. Usage: go run ./hack/arch-lint [-root .]
package main

import (
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const modulePath = "github.com/ayege/cigua"

// layer lists the module-internal packages a directory tree may import.
type layer struct {
	dir   string
	allow []string
}

var layers = []layer{
	{dir: "core/domain", allow: []string{"core/domain"}},
	{dir: "core/ports", allow: []string{"core/domain", "core/ports"}},
	{dir: "core/app", allow: []string{"core/domain", "core/ports", "core/app"}},
}

// labelRule keeps provenance labeling in the core (ADR-0016).
// Inbound adapters and presenters report facts (direction,
// role, domain.Origin kinds, attributes); app.ProvenanceOf decides the
// label and only the core reads or writes flow state. A non-test file under
// dirs that imports one of imports, or names one of names, is a violation.
// Before, the proxy adapter labelled content itself and the Scan API did
// not, so flow control never fired for SDK users.
var labelRule = struct {
	dirs    []string
	imports []string
	names   map[string][]string // module-relative package -> identifiers
}{
	dirs:    []string{"adapters/inbound", "adapters/present"},
	imports: []string{"adapters/outbound/flowstore"},
	names: map[string][]string{
		"core/app": {"ClassOf", "FlowFacts", "ProvenanceOf", "ProvenanceTracker"},
		"core/domain": {"LabelDefinition", "LabelExplains", "LabelFlagged", "LabelUntrusted", "Provenance", "ProvenanceKey",
			"ProvenanceLabel", "ProvenanceRecord", "ProvenanceView", "ProvModel", "ProvTrusted", "ProvUnknown", "ProvUntrusted",
			"ProvUser", "ValueHash"},
	},
}

// internalDir holds the code shared between binaries and adapters; wiringDir,
// the composition root inside it, is the one package there that may import
// others. The internal-stdlib-only rule in .golangci.yml mirrors both.
const (
	internalDir = "internal"
	wiringDir   = internalDir + "/wiring"
)

// testHelpers are the packages that exist for tests: the in-memory fakes of
// the core's ports, test credentials, and the contract tests every store
// implementation runs. A non-test file outside them that imports one is a
// violation. Add a new test helper package here and to the no-test-helpers
// rule in .golangci.yml; a test fails when the two differ.
var testHelpers = []string{
	"adapters/outbound/credentials/credtest",
	"adapters/outbound/flowstore/flowstoretest",
	"adapters/outbound/sessionstore/sessionstoretest",
	"core/ports/fakes",
}

func main() {
	root := flag.String("root", ".", "repository root")
	flag.Parse()

	violations, err := check(*root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "arch-lint:", err)
		os.Exit(2)
	}
	for _, v := range violations {
		fmt.Println(v)
	}
	if len(violations) > 0 {
		fmt.Fprintf(os.Stderr, "arch-lint: %d violation(s) of the dependency, internal/, labeling or test-helper rule (see docs/adr/0003-clean-architecture.md)\n", len(violations))
		os.Exit(1)
	}
	fmt.Println("arch-lint: ok")
}

// check returns one message per forbidden import (in core/ or internal/),
// labeling violation or test helper imported outside tests, sorted.
func check(root string) ([]string, error) {
	var out []string
	fset := token.NewFileSet()
	for _, l := range layers {
		dir := filepath.Join(root, filepath.FromSlash(l.dir))
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			continue
		}
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if name := d.Name(); name == "testdata" || name == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") {
				return nil
			}
			f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			for _, imp := range f.Imports {
				p, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					return err
				}
				if reason := forbidden(p, l.allow); reason != "" {
					rel, _ := filepath.Rel(root, path)
					out = append(out, fmt.Sprintf("%s: %s imports %q: %s",
						filepath.ToSlash(rel), l.dir, p, reason))
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	shared, err := checkInternal(root, fset)
	if err != nil {
		return nil, err
	}
	out = append(out, shared...)
	labels, err := checkLabels(root, fset)
	if err != nil {
		return nil, err
	}
	out = append(out, labels...)
	helpers, err := checkTestHelpers(root, fset)
	if err != nil {
		return nil, err
	}
	out = append(out, helpers...)
	sort.Strings(out)
	return out, nil
}

// checkInternal returns one message per import, in a package under
// internalDir outside wiringDir, of anything but the standard library and
// the package itself (which its external tests import). Test files count.
func checkInternal(root string, fset *token.FileSet) ([]string, error) {
	var out []string
	dir := filepath.Join(root, internalDir)
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return nil, nil
	}
	err := filepath.WalkDir(dir, func(file string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, file)
		rel = filepath.ToSlash(rel)
		if e.IsDir() {
			if name := e.Name(); name == "testdata" || name == "vendor" || rel == wiringDir {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(file, ".go") {
			return nil
		}
		f, err := parser.ParseFile(fset, file, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return err
			}
			if p != modulePath+"/"+path.Dir(rel) && !isStdlib(p) {
				out = append(out, fmt.Sprintf("%s: imports %q: a package under %s/ other than wiring imports only the standard library", rel, p, internalDir))
			}
		}
		return nil
	})
	return out, err
}

// checkTestHelpers returns one message per non-test file, outside the test
// helpers, that imports one of testHelpers. It walks the whole tree but
// hidden directories (other worktrees), testdata, vendor and node_modules.
func checkTestHelpers(root string, fset *token.FileSet) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(file string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			if name := e.Name(); file != root && (strings.HasPrefix(name, ".") || name == "testdata" || name == "vendor" || name == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(file, ".go") || strings.HasSuffix(file, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, file)
		rel = filepath.ToSlash(rel)
		if isTestHelper(path.Dir(rel)) {
			return nil
		}
		f, err := parser.ParseFile(fset, file, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return err
			}
			if r, ok := strings.CutPrefix(p, modulePath+"/"); ok && isTestHelper(r) {
				out = append(out, fmt.Sprintf("%s: imports %q: a test helper; only test files may import it (B432)", rel, p))
			}
		}
		return nil
	})
	return out, err
}

// isTestHelper reports whether the module-relative package rel is one of
// testHelpers or under one.
func isTestHelper(rel string) bool {
	return slices.ContainsFunc(testHelpers, func(h string) bool { return rel == h || strings.HasPrefix(rel, h+"/") })
}

// checkLabels returns one message per violation of labelRule.
func checkLabels(root string, fset *token.FileSet) ([]string, error) {
	var out []string
	for _, d := range labelRule.dirs {
		dir := filepath.Join(root, filepath.FromSlash(d))
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			continue
		}
		err := filepath.WalkDir(dir, func(file string, e fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if e.IsDir() {
				if name := e.Name(); name == "testdata" || name == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(file, ".go") || strings.HasSuffix(file, "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, file)
			rel = filepath.ToSlash(rel)
			const why = "only the core assigns provenance labels and reads flow state (ADR-0016, amendment of 2026-12-04)"
			local := map[string]string{} // name the file uses -> watched package
			for _, imp := range f.Imports {
				p, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					return err
				}
				r, ok := strings.CutPrefix(p, modulePath+"/")
				if !ok {
					continue
				}
				for _, banned := range labelRule.imports {
					if r == banned || strings.HasPrefix(r, banned+"/") {
						out = append(out, fmt.Sprintf("%s: imports %q: %s", rel, p, why))
					}
				}
				if _, watched := labelRule.names[r]; !watched {
					continue
				}
				name := path.Base(r)
				if imp.Name != nil {
					name = imp.Name.Name
				}
				if name == "." {
					out = append(out, fmt.Sprintf("%s: dot-imports %q: arch-lint cannot check the names it uses", rel, p))
				}
				local[name] = r
			}
			ast.Inspect(f, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				x, ok := sel.X.(*ast.Ident)
				if !ok {
					return true
				}
				if pkg, ok := local[x.Name]; ok && slices.Contains(labelRule.names[pkg], sel.Sel.Name) {
					out = append(out, fmt.Sprintf("%s:%d: names %s.%s: %s", rel, fset.Position(sel.Pos()).Line, x.Name, sel.Sel.Name, why))
				}
				return true
			})
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// forbidden returns why importPath is not allowed, or "" if it is.
func forbidden(importPath string, allow []string) string {
	if importPath == modulePath || strings.HasPrefix(importPath, modulePath+"/") {
		rel := strings.TrimPrefix(strings.TrimPrefix(importPath, modulePath), "/")
		for _, a := range allow {
			if rel == a || strings.HasPrefix(rel, a+"/") {
				return ""
			}
		}
		return "points outward or sideways"
	}
	if isStdlib(importPath) {
		return ""
	}
	return "third-party import in core"
}

// isStdlib reports whether importPath looks like a standard-library package:
// its first element has no dot. cgo ("C") does not count as one.
func isStdlib(importPath string) bool {
	if importPath == "C" {
		return false
	}
	first, _, _ := strings.Cut(importPath, "/")
	return !strings.Contains(first, ".")
}
