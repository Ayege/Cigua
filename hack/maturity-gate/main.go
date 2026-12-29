// Command maturity-gate fails the build when go.mod, a Helm chart or the plugin
// index references something that is not on the allowlist (ADR-0001).
//
// Checked inputs (missing files are skipped):
//   - the allowlist itself: every A-adr (CNCF Incubating) line names an
//     ADR-NNNN in its note, and docs/adr has that ADR's file
//   - go.mod: every direct require (lines marked "// indirect" are skipped here)
//   - every `direct` line: the one package it lists is imported only by the
//     package it names and linked only into the binary it names, and its ADR
//     has a file (ADR-0084)
//   - the modules `go list -deps ./cmd/cigua-guard` links, the request path:
//     each is under a `go` prefix or listed as `linked`, so a new
//     transitive module in the guard fails the build until someone reviews it
//   - deploy/helm/*/Chart.yaml: every dependency "repository:" URL
//   - plugins/index.yaml: every "image:" reference, which must also be pinned
//     by @sha256 digest
//   - the plugin column of docs/feature-map.md and of the design skill's
//     feature map (thureon.skill): a plugin the index rejects is named only
//     under "Compared, not admitted", and one under "Shipped" is a
//     reference plugin (ADR-0079)
//
// Usage: go run ./hack/maturity-gate [-root .] [-allowlist hack/maturity-gate/allowlist.txt]
package main

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/catalog"
)

type entry struct {
	kind, prefix, tier string
	note               string // the text after "#"
	importer, binary   string // kind direct: the one importing package and the one binary
	line               int
}

type allowlist []entry

func main() {
	root := flag.String("root", ".", "repository root")
	allowPath := flag.String("allowlist", "", "allowlist file (default <root>/hack/maturity-gate/allowlist.txt)")
	flag.Parse()
	if *allowPath == "" {
		*allowPath = filepath.Join(*root, "hack", "maturity-gate", "allowlist.txt")
	}

	violations, err := run(*root, *allowPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "maturity-gate:", err)
		os.Exit(2)
	}
	for _, v := range violations {
		fmt.Println(v)
	}
	if len(violations) > 0 {
		fmt.Fprintf(os.Stderr, "maturity-gate: %d violation(s); see docs/adr/0001-maturity-gate.md\n", len(violations))
		os.Exit(1)
	}
	fmt.Println("maturity-gate: ok")
}

func run(root, allowPath string) ([]string, error) {
	f, err := os.Open(allowPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	al, err := parseAllowlist(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", allowPath, err)
	}

	out := adrProblems(root, allowPath, al)

	mods, err := readLines(filepath.Join(root, "go.mod"), parseGoMod)
	if err != nil {
		return nil, err
	}
	var graph map[string]goPackage
	if al.has("direct") {
		if graph, err = importGraph(root); err != nil {
			return nil, err
		}
	}
	for _, m := range mods {
		if !al.allows("go", m) && !al.allowsDirect(graph, m) {
			out = append(out, fmt.Sprintf("go.mod: module %q is not on the allowlist", m))
		}
	}
	derrs, dwarns := directProblems(al, graph)
	out = append(out, derrs...)

	linked, err := linkedModules(root)
	if err != nil {
		return nil, err
	}
	lerrs, lwarns := linkedProblems(al, mods, linked)
	out = append(out, lerrs...)
	for _, w := range append(lwarns, dwarns...) {
		fmt.Fprintln(os.Stderr, "maturity-gate: warning: "+w)
	}

	charts, _ := filepath.Glob(filepath.Join(root, "deploy", "helm", "*", "Chart.yaml"))
	for _, c := range charts {
		repos, err := readLines(c, yamlValues("repository"))
		if err != nil {
			return nil, err
		}
		rel, _ := filepath.Rel(root, c)
		for _, r := range repos {
			if !al.allows("chart", r) {
				out = append(out, fmt.Sprintf("%s: chart repository %q is not on the allowlist", filepath.ToSlash(rel), r))
			}
		}
	}

	images, err := readLines(filepath.Join(root, "plugins", "index.yaml"), yamlValues("image"))
	if err != nil {
		return nil, err
	}
	for _, img := range images {
		if !strings.Contains(img, "@sha256:") {
			out = append(out, fmt.Sprintf("plugins/index.yaml: image %q is not pinned by digest", img))
		}
		if !al.allows("image", img) {
			out = append(out, fmt.Sprintf("plugins/index.yaml: image %q is not on the allowlist", img))
		}
	}

	// ADR-0019 plugin lifecycle: owner and tier on every admitted plugin, at
	// most two supported detector plugins per category.
	if entries, err := pluginrt.LoadIndex(filepath.Join(root, "plugins", "index.yaml")); err == nil {
		errs, warns := pluginrt.LifecycleProblems(entries, catalog.Default())
		for _, e := range errs {
			out = append(out, "plugins/index.yaml: "+e)
		}
		for _, w := range warns {
			fmt.Fprintln(os.Stderr, "maturity-gate: warning: plugins/index.yaml: "+w)
		}
		fm, err := featureMapProblems(root, entries)
		if err != nil {
			return nil, err
		}
		out = append(out, fm...)
	} else {
		return nil, err
	}

	sort.Strings(out)
	return out, nil
}

func parseAllowlist(r io.Reader) (allowlist, error) {
	var al allowlist
	s := bufio.NewScanner(r)
	for n := 1; s.Scan(); n++ {
		line, note, _ := strings.Cut(s.Text(), "#")
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 3 {
			return nil, fmt.Errorf("line %d: want \"<kind> <prefix> <tier>\", got %q", n, strings.TrimSpace(line))
		}
		switch fields[0] {
		case "go", "chart", "image", "linked", "direct":
		default:
			return nil, fmt.Errorf("line %d: unknown kind %q", n, fields[0])
		}
		switch fields[2] {
		case "A", "A-adr", "F", "G", "L", "C", "T":
		default:
			return nil, fmt.Errorf("line %d: unknown tier %q", n, fields[2])
		}
		// A linked module is reviewed one by one: tier T, and a note that
		// names the direct dependency that brings it. A direct entry is tier
		// T too: one package, whose note names its ADR, importer and binary.
		if (fields[0] == "linked" || fields[0] == "direct") != (fields[2] == "T") {
			return nil, fmt.Errorf("line %d: kinds linked and direct and tier T go together, got %q", n, strings.TrimSpace(line))
		}
		if fields[0] == "linked" && !strings.Contains(strings.ToLower(note), "via ") {
			return nil, fmt.Errorf("line %d: a linked entry names its direct dependency in the note (\"# via <module>\")", n)
		}
		e := entry{kind: fields[0], prefix: fields[1], tier: fields[2], note: note, line: n}
		if e.kind == "direct" {
			m := directScope.FindStringSubmatch(note)
			if m == nil || strings.HasSuffix(e.prefix, "/") {
				return nil, fmt.Errorf("line %d: a direct entry lists one package, and its note says \"ADR-NNNN: imported only by <package dir>, linked only into <cmd dir>\"", n)
			}
			e.importer, e.binary = m[1], m[2]
		}
		al = append(al, e)
	}
	return al, s.Err()
}

// adrRef is an ADR named in an allowlist note.
var adrRef = regexp.MustCompile(`ADR-(\d{4})`)

// directScope reads the importer and the binary a direct entry's note names.
var directScope = regexp.MustCompile(`\bimported only by ([^\s,;]+), linked only into ([^\s,;]+)`)

// adrProblems reports A-adr and direct entries whose note names no ADR, or an
// ADR with no file in docs/adr: Incubating projects need an ADR (ADR-0001),
// and so does a direct require of a reviewed module (ADR-0084).
func adrProblems(root, allowPath string, al allowlist) []string {
	name := filepath.Base(allowPath)
	if rel, err := filepath.Rel(root, allowPath); err == nil {
		name = filepath.ToSlash(rel)
	}
	var out []string
	for _, e := range al {
		if e.tier != "A-adr" && e.kind != "direct" {
			continue
		}
		refs := adrRef.FindAllStringSubmatch(e.note, -1)
		if len(refs) == 0 {
			out = append(out, fmt.Sprintf("%s:%d: %s entry %s names no ADR-NNNN in its note", name, e.line, e.label(), e.prefix))
		}
		for _, r := range refs {
			if files, _ := filepath.Glob(filepath.Join(root, "docs", "adr", r[1]+"-*.md")); len(files) == 0 {
				out = append(out, fmt.Sprintf("%s:%d: %s entry %s names %s, which has no file in docs/adr", name, e.line, e.label(), e.prefix, r[0]))
			}
		}
	}
	return out
}

// label is how a message calls an entry that needs an ADR.
func (e entry) label() string {
	if e.kind == "direct" {
		return e.kind
	}
	return e.tier
}

func (al allowlist) has(kind string) bool {
	return slices.ContainsFunc(al, func(e entry) bool { return e.kind == kind })
}

// allowsDirect reports whether m is the module a direct entry's package is
// from, as the go command resolved it.
func (al allowlist) allowsDirect(graph map[string]goPackage, m string) bool {
	return slices.ContainsFunc(al, func(e entry) bool { return e.kind == "direct" && graph[e.prefix].module == m })
}

// directProblems checks each direct entry against the import graph. Of the
// entry's module, this repository imports that package only, and from the
// importer only; of its binaries only the entry's links the package, whoever
// imports it on the way. An entry nothing uses is a warning, so a line can
// land before its require.
func directProblems(al allowlist, graph map[string]goPackage) (errs, warns []string) {
	for _, e := range al {
		if e.kind != "direct" {
			continue
		}
		used := false
		for _, p := range slices.Sorted(maps.Keys(graph)) {
			if !graph[p].main {
				continue
			}
			dir := strings.TrimPrefix(p, graph[p].module+"/")
			for _, imp := range graph[p].imports {
				if imp == e.prefix && dir == e.importer {
					used = true
				} else if imp == e.prefix || graph[e.prefix].module != "" && graph[imp].module == graph[e.prefix].module {
					errs = append(errs, fmt.Sprintf("allowlist line %d: %s imports %s; only %s may import %s, and no other package of its module", e.line, dir, imp, e.importer, e.prefix))
				}
			}
			if strings.HasPrefix(dir, "cmd/") && dir != e.binary && reaches(graph, p, e.prefix) {
				errs = append(errs, fmt.Sprintf("allowlist line %d: %s links %s; only %s may", e.line, dir, e.prefix, e.binary))
			}
		}
		if !used {
			warns = append(warns, fmt.Sprintf("allowlist line %d: %s does not import %s; drop it", e.line, e.importer, e.prefix))
		}
	}
	return errs, warns
}

// reaches reports whether package from imports package to, directly or not.
func reaches(graph map[string]goPackage, from, to string) bool {
	seen := map[string]bool{from: true}
	for todo := []string{from}; len(todo) > 0; {
		p := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if p == to {
			return true
		}
		for _, imp := range graph[p].imports {
			if !seen[imp] {
				seen[imp] = true
				todo = append(todo, imp)
			}
		}
	}
	return false
}

func (al allowlist) allows(kind, ref string) bool {
	for _, e := range al {
		if e.kind == kind && matches(e.prefix, ref) {
			return true
		}
	}
	return false
}

// matches reports whether ref falls under prefix, respecting path boundaries.
func matches(prefix, ref string) bool {
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(ref, prefix)
	}
	if ref == prefix {
		return true
	}
	for _, sep := range []string{"/", "@", ":"} {
		if strings.HasPrefix(ref, prefix+sep) {
			return true
		}
	}
	return false
}

// guardPlatforms are the platforms the guard is released for (.goreleaser.yaml
// and the multi-arch images). The gate lists what those builds link, with
// cgo off and no build tags, not what the host's GOOS, GOARCH, cgo setting or
// GOFLAGS would link: a laptop and CI see the same set, and a module only one
// release platform links is still reviewed.
var guardPlatforms = []string{"linux/amd64", "linux/arm64"}

// linkedModules lists the modules, other than the main one, that
// `go list -deps ./cmd/cigua-guard` links into the guard, one go list call
// per release platform. A root without a go.mod has none. A variable so tests
// can stand in for go.
var linkedModules = func(root string) ([]string, error) {
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	seen := map[string]bool{}
	var mods []string
	for _, p := range guardPlatforms {
		out, err := goListDeps(root, p, "{{with .Module}}{{if not .Main}}{{.Path}}{{end}}{{end}}", "./cmd/cigua-guard")
		if err != nil {
			return nil, err
		}
		for _, m := range strings.Fields(out) {
			if !seen[m] {
				seen[m] = true
				mods = append(mods, m)
			}
		}
	}
	sort.Strings(mods)
	return mods, nil
}

// goListDeps runs `go list -deps` for one platform, whatever the host sets.
func goListDeps(root, platform, format string, pkgs ...string) (string, error) {
	goos, goarch, _ := strings.Cut(platform, "/")
	cmd := exec.Command("go", append([]string{"list", "-deps", "-f", format}, pkgs...)...) // #nosec G204 -- fixed program; the arguments are constants of this file
	cmd.Dir = root
	// Non-empty values, so a `go env -w` setting cannot stand in either.
	cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+goarch, "CGO_ENABLED=0", "GOFLAGS=-mod=readonly", "GOWORK=off")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("go list -deps %s (%s): %w: %s", strings.Join(pkgs, " "), platform, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

// goPackage is one package of the import graph.
type goPackage struct {
	module  string
	main    bool // of this repository's module
	imports []string
}

// importGraph lists what every package of the repository and of its
// dependencies imports, test files and the standard library left out, over
// the guard's release platforms. A root without a go.mod has none. A variable
// so tests can stand in for go.
var importGraph = func(root string) (map[string]goPackage, error) {
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	graph := map[string]goPackage{}
	for _, p := range guardPlatforms {
		out, err := goListDeps(root, p, `{{if .Module}}{{.ImportPath}} {{.Module.Path}} {{.Module.Main}} {{join .Imports " "}}{{end}}`, "./...")
		if err != nil {
			return nil, err
		}
		for line := range strings.Lines(out) {
			f := strings.Fields(line)
			if len(f) < 3 {
				continue
			}
			imports := append(graph[f[0]].imports, f[3:]...)
			slices.Sort(imports)
			graph[f[0]] = goPackage{module: f[1], main: f[2] == "true", imports: slices.Compact(imports)}
		}
	}
	return graph, nil
}

// viaRef reads the direct dependency a linked entry's note names.
var viaRef = regexp.MustCompile(`(?i)\bvia\s+(\S+)`)

// linkedProblems reports a linked module that is neither a direct require
// under a go prefix nor listed as linked, and (as warnings) linked entries
// the guard no longer links, which a tidy-up should drop. A linked
// entry matches its module exactly: a new submodule of a reviewed module is
// a new module to review. The dependency a linked entry names after "via"
// must be a direct require, so the note says who brings the module in.
func linkedProblems(al allowlist, direct, linked []string) (errs, warns []string) {
	isDirect := map[string]bool{}
	for _, m := range direct {
		isDirect[m] = true
	}
	listed := map[string]bool{}
	for _, e := range al {
		if e.kind == "linked" {
			listed[e.prefix] = true
		}
	}
	links := map[string]bool{}
	for _, m := range linked {
		links[m] = true
		if isDirect[m] || al.allows("go", m) || listed[m] {
			continue
		}
		errs = append(errs, fmt.Sprintf("cmd/cigua-guard: linked module %q is not on the allowlist (a direct require is checked under go.mod; a transitive one needs a \"linked %s T # via <direct dependency>\" line, ADR-0001)", m, m))
	}
	for _, e := range al {
		if e.kind != "linked" {
			continue
		}
		if v := viaRef.FindStringSubmatch(e.note); v == nil || !isDirect[v[1]] {
			via := ""
			if v != nil {
				via = v[1]
			}
			errs = append(errs, fmt.Sprintf("allowlist line %d: linked module %s names %q after via, which is not a direct require in go.mod", e.line, e.prefix, via))
		}
		if !links[e.prefix] {
			warns = append(warns, fmt.Sprintf("allowlist line %d: linked module %s is not linked into cmd/cigua-guard any more; drop it", e.line, e.prefix))
		}
	}
	return errs, warns
}

// readLines applies parse to the file; a missing file yields no values.
func readLines(path string, parse func(io.Reader) ([]string, error)) ([]string, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	vals, err := parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return vals, nil
}

// parseGoMod returns the module paths of direct requires.
func parseGoMod(r io.Reader) ([]string, error) {
	var mods []string
	inBlock := false
	s := bufio.NewScanner(r)
	for s.Scan() {
		raw := s.Text()
		indirect := strings.Contains(raw, "// indirect")
		code, _, _ := strings.Cut(raw, "//")
		line := strings.TrimSpace(code)
		switch {
		case inBlock && line == ")":
			inBlock = false
		case line == "require (":
			inBlock = true
		case inBlock:
			if f := strings.Fields(line); len(f) >= 2 && !indirect {
				mods = append(mods, f[0])
			}
		case strings.HasPrefix(line, "require "):
			if f := strings.Fields(line); len(f) >= 3 && !indirect {
				mods = append(mods, f[1])
			}
		}
	}
	return mods, s.Err()
}

// yamlValues returns a parser collecting scalar values of "key:" lines. It is a
// deliberately small line scanner so the gate stays stdlib-only; it handles the
// flat "key: value" and "- key: value" shapes used by Chart.yaml and the index.
func yamlValues(key string) func(io.Reader) ([]string, error) {
	re := regexp.MustCompile(`^\s*(?:-\s+)?` + regexp.QuoteMeta(key) + `:\s*["']?([^"'\s#]+)`)
	return func(r io.Reader) ([]string, error) {
		var vals []string
		s := bufio.NewScanner(r)
		for s.Scan() {
			if m := re.FindStringSubmatch(s.Text()); m != nil {
				vals = append(vals, m[1])
			}
		}
		return vals, s.Err()
	}
}
