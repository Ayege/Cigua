// Command maturity-gate fails the build when go.mod, a Helm chart or the plugin
// index references something that is not on the allowlist (ADR-0001).
//
// Checked inputs (missing files are skipped):
//   - the allowlist itself: every A-adr (CNCF Incubating) line names an
//     ADR-NNNN in its note, and docs/adr has that ADR's file
//   - go.mod: every direct require (lines marked "// indirect" are skipped;
//     transitive dependencies are owned by the direct dependency's project)
//   - deploy/helm/*/Chart.yaml: every dependency "repository:" URL
//   - plugins/index.yaml: every "image:" reference, which must also be pinned
//     by @sha256 digest
//
// Usage: go run ./hack/maturity-gate [-root .] [-allowlist hack/maturity-gate/allowlist.txt]
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/catalog"
)

type entry struct {
	kind, prefix, tier string
	note               string // the text after "#"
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

	if mods, err := readLines(filepath.Join(root, "go.mod"), parseGoMod); err != nil {
		return nil, err
	} else {
		for _, m := range mods {
			if !al.allows("go", m) {
				out = append(out, fmt.Sprintf("go.mod: module %q is not on the allowlist", m))
			}
		}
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
		case "go", "chart", "image":
		default:
			return nil, fmt.Errorf("line %d: unknown kind %q", n, fields[0])
		}
		switch fields[2] {
		case "A", "A-adr", "F", "G", "L", "C":
		default:
			return nil, fmt.Errorf("line %d: unknown tier %q", n, fields[2])
		}
		al = append(al, entry{kind: fields[0], prefix: fields[1], tier: fields[2], note: note, line: n})
	}
	return al, s.Err()
}

// adrRef is an ADR named in an allowlist note.
var adrRef = regexp.MustCompile(`ADR-(\d{4})`)

// adrProblems reports A-adr entries whose note names no ADR, or an ADR with
// no file in docs/adr: Incubating projects need an ADR (ADR-0001, B406).
func adrProblems(root, allowPath string, al allowlist) []string {
	name := filepath.Base(allowPath)
	if rel, err := filepath.Rel(root, allowPath); err == nil {
		name = filepath.ToSlash(rel)
	}
	var out []string
	for _, e := range al {
		if e.tier != "A-adr" {
			continue
		}
		refs := adrRef.FindAllStringSubmatch(e.note, -1)
		if len(refs) == 0 {
			out = append(out, fmt.Sprintf("%s:%d: A-adr entry %s names no ADR-NNNN in its note", name, e.line, e.prefix))
		}
		for _, r := range refs {
			if files, _ := filepath.Glob(filepath.Join(root, "docs", "adr", r[1]+"-*.md")); len(files) == 0 {
				out = append(out, fmt.Sprintf("%s:%d: A-adr entry %s names %s, which has no file in docs/adr", name, e.line, e.prefix, r[0]))
			}
		}
	}
	return out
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
