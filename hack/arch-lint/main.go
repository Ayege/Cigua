// Command arch-lint enforces the Clean Architecture dependency rule from
// ADR-0003: imports inside core/ point inward only.
//
//	core/domain -> stdlib
//	core/ports  -> stdlib, core/domain
//	core/app    -> stdlib, core/domain, core/ports
//
// It complements the golangci-lint depguard rules so the check also runs
// without golangci-lint installed. Usage: go run ./hack/arch-lint [-root .]
package main

import (
	"flag"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const modulePath = "github.com/thureon/thureon"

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
		fmt.Fprintf(os.Stderr, "arch-lint: %d violation(s) of the dependency rule (see docs/adr/0003-clean-architecture.md)\n", len(violations))
		os.Exit(1)
	}
	fmt.Println("arch-lint: ok")
}

// check returns one message per forbidden import, sorted.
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
	sort.Strings(out)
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
// its first element has no dot. cgo ("C") is not allowed in core.
func isStdlib(importPath string) bool {
	if importPath == "C" {
		return false
	}
	first, _, _ := strings.Cut(importPath, "/")
	return !strings.Contains(first, ".")
}
