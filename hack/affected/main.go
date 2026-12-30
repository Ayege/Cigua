// Command affected runs the checks a change can break, and only those.
//
// It compares the working tree with a base (the merge base with main unless
// -base says otherwise), maps every changed file to its Go package, and
// tests those packages and every package that depends on one of them,
// through its own imports or its tests'. A change outside Go code runs the
// check that owns the path (the chart scripts, the Python suites, the policy
// tests, the backlog check). A change to a file every package depends on
// (go.mod, go.sum, the Makefile, the lint config) runs the whole suite.
//
// Usage: go run ./hack/affected [-base main] [-n]
//
//	-n  print the commands and run none
//
// The full suite stays `make ci`; this is the check for one change. Paths
// come from git and go list and are passed to commands as arguments, never
// through a shell.
//
// Exit status: 0, 1 when a check fails, 2 on a usage or tooling error.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// everything names the files whose change can affect any package.
var everything = map[string]bool{"go.mod": true, "go.sum": true, "Makefile": true, ".golangci.yml": true}

// rule is a check owned by a path: it runs when a changed file is under
// one of its prefixes.
type rule struct {
	prefixes []string
	cmd      []string
	dir      string // working directory, relative to the root; "" is the root
}

// rules are the checks outside `go test`. The reference and SDK checks
// regenerate from flags, CRDs, the catalog, chart values and the OpenAPI
// file, so a change to any of those sources runs them.
var rules = []rule{
	{prefixes: []string{"docs/backlog.md", "hack/backlog/"}, cmd: []string{"make", "backlog-check"}},
	{prefixes: []string{"policies/"}, cmd: []string{"make", "policy-test"}},
	{prefixes: []string{"actions/", ".github/workflows/", "hack/release-check.sh", "hack/release-check-test.sh", "hack/release-image.sh", "hack/intel-workflow-test.sh", "hack/skill-feed-workflow-test.sh", "hack/skill-feed-protection.sh", "hack/ci-changes.sh", "hack/ci-changes-test.sh", "hack/lib/", "hack/e2e-lib-test.sh", "hack/e2e/", "hack/compat-pins-test.sh"}, cmd: []string{"make", "actions-test"}},
	{prefixes: []string{"go.mod", "deploy/helm/", "plugins/index.yaml", "hack/maturity-gate/"}, cmd: []string{"make", "maturity-gate"}},
	{prefixes: []string{"cmd/", "api/", "catalog/", "contracts/", "deploy/helm/", "internal/wiring/", "adapters/inbound/", "hack/refgen/", "hack/sdkgen/", "docs/reference/", "sdk/"},
		cmd: []string{"make", "reference-check", "sdk-check"}},
	{prefixes: []string{"sdk/python/"}, cmd: []string{"uv", "run", "--extra", "dev", "pytest", "-q", "tests"}, dir: "sdk/python"},
	{prefixes: []string{"plugins/pickle-scanner/"}, cmd: []string{"python3", "-m", "unittest", "plugins/pickle-scanner/test_scanner.py"}},
	{prefixes: []string{"hack/bench/fetch-datasets.sh", "hack/bench/dataset_rows.py", "hack/bench/seen-payloads.txt", "hack/bench/test_dataset_rows.py", "hack/bench/nightly.sh"}, cmd: []string{"python3", "-m", "unittest", "hack/bench/test_dataset_rows.py"}},
	{prefixes: []string{"hack/bench/split_suite.py", "hack/bench/test_split_suite.py"}, cmd: []string{"python3", "-m", "unittest", "hack/bench/test_split_suite.py"}},
	{prefixes: []string{"hack/bench/split_suite.py", "hack/bench/content_split.py", "hack/bench/test_content_split.py"}, cmd: []string{"uv", "run", "--no-project", "--with", "pyyaml==6.0.3", "python", "-m", "unittest", "hack/bench/test_content_split.py"}},
	{prefixes: []string{"hack/bench/pypi_files.py", "hack/bench/pypi-wheels.txt", "hack/bench/program_calls.py", "hack/bench/test_programs.py"}, cmd: []string{"python3", "-m", "unittest", "hack/bench/test_programs.py"}},
	{prefixes: []string{"hack/eval/flow-release/"}, cmd: []string{"python3", "-m", "unittest", "hack/eval/flow-release/test_harness.py"}},
	{prefixes: []string{"hack/bench/pinned_files.py", "hack/bench/nuclei-cmdi.txt", "hack/bench/arg-values.txt", "hack/bench/cmdi_parts.py", "hack/bench/program_calls.py", "hack/bench/test_pinned_files.py"}, cmd: []string{"python3", "-m", "unittest", "hack/bench/test_pinned_files.py"}},
	{prefixes: []string{"bench/reports/", "docs/assets/charts/"}, cmd: []string{"go", "run", "./hack/benchcharts", "-check"}},
	{prefixes: docsTestPaths, cmd: []string{"make", "docs-test"}},
}

// docsTestPaths are what the guide tests read: the guides and their scripts,
// the catalog every count comes from, the commands and the code that print
// the output a guide shows, the example repositories and scorecards the
// guides run on, and the plugins they start. Only the docs workflow runs
// `make docs-test` on its own; a change to these runs it here.
var docsTestPaths = []string{
	"docs/guides/", "hack/docs/", "catalog/", "cmd/", "adapters/present/",
	"adapters/inbound/cli/", "adapters/inbound/console/", "examples/",
	"bench/scorecards/", "plugins/",
}

// pkg is what `go list -json` says about one package.
type pkg struct {
	ImportPath   string
	Dir          string
	Deps         []string
	TestImports  []string
	XTestImports []string
}

// plan is what a change needs run.
type plan struct {
	all      bool     // a file every package depends on changed
	packages []string // import paths to vet and test, sorted
	lint     []string // directories of the changed packages, relative, sorted
	modules  []string // nested modules with a change, relative, sorted
	charts   bool     // the chart changed: run the chart scripts
	rules    []rule
}

// build makes the plan for the changed files (slash-separated, relative to
// root). nested lists the directories of the modules below the root one.
func build(root string, changed []string, pkgs []pkg, nested []string) plan {
	var p plan
	byDir := make(map[string]string, len(pkgs)) // relative dir to import path
	for _, k := range pkgs {
		if rel, err := filepath.Rel(root, k.Dir); err == nil {
			byDir[filepath.ToSlash(rel)] = k.ImportPath
		}
	}
	touched := map[string]bool{}
	lint := map[string]bool{}
	modules := map[string]bool{}
	seenRule := make([]bool, len(rules))
	for _, f := range changed {
		if everything[f] {
			p.all = true
		}
		for i, r := range rules {
			for _, prefix := range r.prefixes {
				if !seenRule[i] && (f == prefix || strings.HasSuffix(prefix, "/") && strings.HasPrefix(f, prefix)) {
					seenRule[i] = true
					p.rules = append(p.rules, r)
				}
			}
		}
		if strings.HasPrefix(f, "deploy/helm/") {
			p.charts = true
		}
		if m := under(f, nested); m != "" {
			modules[m] = true
			continue
		}
		// The nearest directory above the file that is a package owns it:
		// a file in testdata, or one a package embeds, changes that package.
		for dir := pathDir(f); ; dir = pathDir(dir) {
			if ip, ok := byDir[dir]; ok {
				touched[ip] = true
				lint[dir] = true
				break
			}
			if dir == "." {
				break
			}
		}
	}
	deps := make(map[string]map[string]bool, len(pkgs))
	for _, k := range pkgs {
		set := make(map[string]bool, len(k.Deps))
		for _, d := range k.Deps {
			set[d] = true
		}
		deps[k.ImportPath] = set
	}
	// reaches reports whether importing ip pulls in a touched package.
	reaches := func(ip string) bool {
		if touched[ip] {
			return true
		}
		for t := range touched {
			if deps[ip][t] {
				return true
			}
		}
		return false
	}
	for _, k := range pkgs {
		hit := reaches(k.ImportPath)
		for _, t := range append(append([]string(nil), k.TestImports...), k.XTestImports...) {
			hit = hit || reaches(t)
		}
		if hit {
			p.packages = append(p.packages, k.ImportPath)
		}
	}
	sort.Strings(p.packages)
	p.lint = keys(lint)
	p.modules = keys(modules)
	return p
}

func pathDir(f string) string {
	if i := strings.LastIndexByte(f, '/'); i >= 0 {
		return f[:i]
	}
	return "."
}

// under returns the directory in dirs that holds f, or "".
func under(f string, dirs []string) string {
	for _, d := range dirs {
		if strings.HasPrefix(f, d+"/") {
			return d
		}
	}
	return ""
}

func keys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// step is one command to run.
type step struct {
	dir  string
	argv []string
}

// steps turns the plan into commands. lintBin is the pinned golangci-lint,
// or "" when it is not installed; chartScripts are the chart test scripts.
func (p plan) steps(lintBin string, chartScripts []string) []step {
	if p.all {
		return []step{{argv: []string{"make", "ci"}}, {argv: []string{"make", "lint"}}}
	}
	var out []step
	if len(p.packages) > 0 {
		out = append(out,
			step{argv: []string{"go", "run", "./hack/arch-lint"}},
			step{argv: append([]string{"go", "vet"}, p.packages...)},
			step{argv: append([]string{"go", "test", "-race", "-timeout", "20m"}, p.packages...)})
	}
	if lintBin != "" && len(p.lint) > 0 {
		argv := []string{lintBin, "run"}
		for _, d := range p.lint {
			argv = append(argv, "./"+d)
		}
		out = append(out, step{argv: argv})
	}
	for _, m := range p.modules {
		out = append(out, step{dir: m, argv: []string{"go", "test", "-race", "-timeout", "20m", "./..."}})
	}
	for _, r := range p.rules {
		out = append(out, step{dir: r.dir, argv: r.cmd})
	}
	if p.charts {
		for _, s := range chartScripts {
			// Run by its own shebang, as CI does: the scripts are bash.
			out = append(out, step{argv: []string{s}})
		}
	}
	return out
}

func output(dir, name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...) //nolint:gosec // name is "git" or "go" from this file; no shell
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

func lines(b []byte) []string {
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, filepath.ToSlash(l))
		}
	}
	return out
}

// changedFiles lists what differs from the merge base with base: committed,
// staged, unstaged and untracked.
func changedFiles(root, base string) ([]string, error) {
	mb, err := output(root, "git", "merge-base", "--", base, "HEAD")
	if err != nil {
		return nil, err
	}
	diff, err := output(root, "git", "diff", "--name-only", strings.TrimSpace(string(mb)), "--")
	if err != nil {
		return nil, err
	}
	untracked, err := output(root, "git", "ls-files", "--others", "--exclude-standard")
	if err != nil {
		return nil, err
	}
	return append(lines(diff), lines(untracked)...), nil
}

func listPackages(root string) ([]pkg, error) {
	out, err := output(root, "go", "list", "-json=ImportPath,Dir,Deps,TestImports,XTestImports", "./...")
	if err != nil {
		return nil, err
	}
	var pkgs []pkg
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var k pkg
		if err := dec.Decode(&k); errors.Is(err, io.EOF) {
			return pkgs, nil
		} else if err != nil {
			return nil, err
		}
		pkgs = append(pkgs, k)
	}
}

// nestedModules lists the tracked directories below the root that hold a
// go.mod of their own.
func nestedModules(root string) ([]string, error) {
	out, err := output(root, "git", "ls-files", "--", "*/go.mod")
	if err != nil {
		return nil, err
	}
	var dirs []string
	for _, f := range lines(out) {
		dirs = append(dirs, pathDir(f))
	}
	return dirs, nil
}

// lintBinary finds the pinned golangci-lint: in this tree, or, from a git
// worktree, in the main checkout, which is where `make lint` installed it.
func lintBinary(root string) string {
	dirs := []string{root}
	if common, err := output(root, "git", "rev-parse", "--path-format=absolute", "--git-common-dir"); err == nil {
		dirs = append(dirs, filepath.Dir(strings.TrimSpace(string(common))))
	}
	for _, d := range dirs {
		bin := filepath.Join(d, "bin", "tools", "golangci-lint")
		if st, err := os.Stat(bin); err == nil && st.Mode().IsRegular() {
			return bin
		}
	}
	return ""
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("affected", flag.ContinueOnError)
	fs.SetOutput(stderr)
	base := fs.String("base", "main", "the branch or commit the change is compared with")
	dry := fs.Bool("n", false, "print the commands and run none")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: affected [-base main] [-n]")
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "affected:", err)
		return 2
	}
	top, err := output(".", "git", "rev-parse", "--show-toplevel")
	if err != nil {
		return fail(err)
	}
	root := strings.TrimSpace(string(top))
	changed, err := changedFiles(root, *base)
	if err != nil {
		return fail(err)
	}
	if len(changed) == 0 {
		fmt.Fprintf(stdout, "affected: nothing differs from %s\n", *base)
		return 0
	}
	pkgs, err := listPackages(root)
	if err != nil {
		return fail(err)
	}
	nested, err := nestedModules(root)
	if err != nil {
		return fail(err)
	}
	lintBin := lintBinary(root)
	if lintBin == "" {
		fmt.Fprintln(stderr, "affected: bin/tools/golangci-lint is not installed (make lint installs it); the lint step is skipped")
	}
	charts, err := filepath.Glob(filepath.Join(root, "hack", "chart-*-test.sh"))
	if err != nil {
		return fail(err)
	}
	sort.Strings(charts)
	p := build(root, changed, pkgs, nested)
	steps := p.steps(lintBin, charts)
	fmt.Fprintf(stdout, "affected: %d files changed, %d of %d packages to test, %d commands\n", len(changed), len(p.packages), len(pkgs), len(steps))
	for _, s := range steps {
		where := ""
		if s.dir != "" {
			where = " (in " + s.dir + ")"
		}
		fmt.Fprintf(stdout, "+ %s%s\n", strings.Join(s.argv, " "), where)
		if *dry {
			continue
		}
		// The command is one of this file's own (go, make, uv, python3, the
		// pinned linter, a tracked chart script); packages come from go list and directories are
		// prefixed with "./", so no argument reads as a flag, and no shell runs.
		cmd := exec.Command(s.argv[0], s.argv[1:]...) //nolint:gosec // see above
		cmd.Dir = filepath.Join(root, s.dir)
		cmd.Stdout, cmd.Stderr = stdout, stderr
		if err := cmd.Run(); err != nil {
			fmt.Fprintf(stderr, "affected: %s: %v\n", strings.Join(s.argv, " "), err)
			return 1
		}
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
