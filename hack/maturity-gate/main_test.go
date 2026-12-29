package main

import (
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/adapters/outbound/pluginrt"
)

func TestParseGoMod(t *testing.T) {
	src := `module github.com/ayege/cigua

go 1.24

require google.golang.org/grpc v1.70.0

require (
	k8s.io/api v0.32.0
	github.com/evil/lib v1.0.0
	github.com/google/go-cmp v0.6.0 // indirect
)
`
	got, err := parseGoMod(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"google.golang.org/grpc", "k8s.io/api", "github.com/evil/lib"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestMatches(t *testing.T) {
	tests := []struct {
		prefix, ref string
		want        bool
	}{
		{"k8s.io/", "k8s.io/client-go", true},
		{"google.golang.org/grpc", "google.golang.org/grpc", true},
		{"google.golang.org/grpc", "google.golang.org/grpc/health", true},
		{"google.golang.org/grpc", "google.golang.org/grpcx", false},
		{"ghcr.io/ayege/presidio", "ghcr.io/ayege/presidio@sha256:abc", true},
		{"ghcr.io/ayege/presidio", "ghcr.io/ayege/presidio:1.0", true},
		{"ghcr.io/ayege/presidio", "ghcr.io/ayege/presidio-evil@sha256:abc", false},
	}
	for _, tt := range tests {
		if got := matches(tt.prefix, tt.ref); got != tt.want {
			t.Errorf("matches(%q, %q) = %v, want %v", tt.prefix, tt.ref, got, tt.want)
		}
	}
}

func TestParseAllowlistRejectsBadLines(t *testing.T) {
	for _, src := range []string{
		"go k8s.io/\n",
		"npm left-pad A\n",
		"go k8s.io/ Z\n",
	} {
		if _, err := parseAllowlist(strings.NewReader(src)); err == nil {
			t.Errorf("parseAllowlist(%q) succeeded, want error", src)
		}
	}
}

func TestRun(t *testing.T) {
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
	stubLinked(t, nil)
	write("allow.txt", "go k8s.io/ A\nchart https://kyverno.github.io/kyverno/ A\nimage ghcr.io/ayege/presidio C\n")
	write("go.mod", "module x\n\nrequire (\n\tk8s.io/api v0.32.0\n\tgithub.com/evil/lib v1.0.0\n)\n")
	write("deploy/helm/cigua/Chart.yaml", "dependencies:\n  - name: kyverno\n    repository: https://kyverno.github.io/kyverno/\n  - name: x\n    repository: \"https://charts.example.com/\"\n")
	write("plugins/index.yaml", "plugins:\n  - name: presidio\n    image: ghcr.io/ayege/presidio:latest\n    tier: community\n    owner: someone\n  - name: other\n    image: docker.io/other/thing@sha256:abc\n")

	got, err := run(root, filepath.Join(root, "allow.txt"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		`deploy/helm/cigua/Chart.yaml: chart repository "https://charts.example.com/" is not on the allowlist`,
		`go.mod: module "github.com/evil/lib" is not on the allowlist`,
		`plugins/index.yaml: image "docker.io/other/thing@sha256:abc" is not on the allowlist`,
		`plugins/index.yaml: image "ghcr.io/ayege/presidio:latest" is not pinned by digest`,
		`plugins/index.yaml: plugin other has no owner (ADR-0019: a plugin without an owner is deprecated)`,
		`plugins/index.yaml: plugin other has tier "" (want supported, community or deprecated)`,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// stubLinked replaces the go list call for the test.
func stubLinked(t *testing.T, mods []string) {
	t.Helper()
	old := linkedModules
	linkedModules = func(string) ([]string, error) { return mods, nil }
	t.Cleanup(func() { linkedModules = old })
}

func TestRepositoryPassesGate(t *testing.T) {
	root := filepath.Join("..", "..")
	got, err := run(root, filepath.Join(root, "hack", "maturity-gate", "allowlist.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) > 0 {
		t.Fatalf("repository fails the maturity gate:\n%s", strings.Join(got, "\n"))
	}
}

// An A-adr line must name an ADR whose file exists: the note was read
// as a comment, so an Incubating dependency passed with no ADR at all.
func TestIncubatingEntryNeedsAnExistingADR(t *testing.T) {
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
	// The test root has ADR-0001 only, so ADR-0002 (a real ADR of this
	// repository, which guide 19's reference check needs) has no file there.
	write("docs/adr/0001-maturity-gate.md", "# ADR-0001\n")
	write("allow.txt", "# header\n"+
		"go google.golang.org/grpc A-adr # gRPC (Incubating), ADR-0001\n"+
		"go github.com/nats-io/ A-adr # NATS (Incubating), approved\n"+
		"go github.com/keycloak/ A-adr # Keycloak, ADR-0001 and ADR-0002\n"+
		"go k8s.io/ A # Kubernetes, no ADR needed\n")
	write("plugins/index.yaml", "plugins: []\n")
	got, err := run(root, filepath.Join(root, "allow.txt"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		`allow.txt:3: A-adr entry github.com/nats-io/ names no ADR-NNNN in its note`,
		`allow.txt:4: A-adr entry github.com/keycloak/ names ADR-0002, which has no file in docs/adr`,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// dependabotEcosystem names the Dependabot ecosystem that updates a file of
// this name, or "" when the file is not a dependency manifest: go.mod, the
// npm and uv lockfiles, pip requirements files, Dockerfiles (Dockerfile,
// Dockerfile.name, name.dockerfile; a .dockerignore beside one is not) and
// composite actions (action.yml), whose pins the github-actions entry at /
// does not read.
func dependabotEcosystem(name string) string {
	lower := strings.ToLower(name)
	switch {
	case name == "go.mod":
		return "gomod"
	case name == "package-lock.json":
		return "npm"
	case name == "uv.lock":
		return "uv"
	case name == "action.yml" || name == "action.yaml":
		return "github-actions"
	case strings.HasPrefix(lower, "requirements") && strings.HasSuffix(lower, ".txt"):
		return "pip"
	case strings.HasSuffix(lower, ".dockerignore"):
		return ""
	case strings.HasPrefix(lower, "dockerfile") || strings.HasSuffix(lower, ".dockerfile"):
		return "docker"
	}
	return ""
}

func TestDependabotEcosystemOfAFile(t *testing.T) {
	for name, want := range map[string]string{
		"go.mod": "gomod", "package-lock.json": "npm", "uv.lock": "uv",
		"requirements.txt": "pip", "requirements-dev.txt": "pip", "Requirements.TXT": "pip",
		"Dockerfile": "docker", "Dockerfile.modelscan": "docker", "dockerfile": "docker", "api.dockerfile": "docker",
		"action.yml": "github-actions", "action.yaml": "github-actions",
		"Dockerfile.dockerignore": "", "go.sum": "", "requirements.md": "", "pyproject.toml": "", "actions.yml": "",
	} {
		if got := dependabotEcosystem(name); got != want {
			t.Errorf("dependabotEcosystem(%q) = %q, want %q", name, got, want)
		}
	}
}

// Every Go module, npm and uv lockfile, pip requirements file,
// Dockerfile and composite action in the tree has a Dependabot entry of its ecosystem for its
// directory, so a new one gets dependency update pull requests too.
func TestDependabotCoversGoModulesAndNpmLockfiles(t *testing.T) {
	root := filepath.Join("..", "..")
	b, err := os.ReadFile(filepath.Join(root, ".github", "dependabot.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Updates []struct {
			Ecosystem string `json:"package-ecosystem"`
			Directory string `json:"directory"`
		} `json:"updates"`
	}
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	covered := map[string]bool{}
	for _, u := range cfg.Updates {
		covered[u.Ecosystem+" "+u.Directory] = true
	}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); p != root && (strings.HasPrefix(n, ".") || n == "node_modules" || n == "testdata" || n == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		eco := dependabotEcosystem(d.Name())
		if eco == "" {
			return nil
		}
		rel, _ := filepath.Rel(root, filepath.Dir(p))
		dir := path.Clean("/" + filepath.ToSlash(rel))
		if !covered[eco+" "+dir] {
			t.Errorf("%s has no Dependabot %s entry for %s", filepath.ToSlash(filepath.Join(rel, d.Name())), eco, dir)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A module linked into the guard that is not a direct require is
// reviewed too: under a go prefix, or listed as linked.
func TestLinkedModulesAreReviewed(t *testing.T) {
	al, err := parseAllowlist(strings.NewReader("go k8s.io/ A\n" +
		"go github.com/direct/dep A\n" +
		"linked github.com/gobwas/glob T # via github.com/open-policy-agent/opa\n" +
		"linked github.com/gone/away T # via k8s.io/client-go\n"))
	if err != nil {
		t.Fatal(err)
	}
	errs, warns := linkedProblems(al,
		[]string{"github.com/direct/dep", "github.com/open-policy-agent/opa", "k8s.io/client-go"},
		[]string{
			"k8s.io/utils",                 // under a go prefix
			"github.com/direct/dep",        // a direct require
			"github.com/gobwas/glob",       // listed
			"github.com/gobwas/glob/extra", // a listed module's submodule is a new module
			"github.com/gobwas/globby",     // not a path prefix match either
			"github.com/evil/transitive",   // unknown
		})
	if len(errs) != 3 {
		t.Fatalf("errs = %v, want the three unlisted modules", errs)
	}
	for i, m := range []string{"github.com/gobwas/glob/extra", "github.com/gobwas/globby", "github.com/evil/transitive"} {
		if !strings.Contains(errs[i], `"`+m+`"`) {
			t.Errorf("errs[%d] = %q, want it to name %s", i, errs[i], m)
		}
	}
	if len(warns) != 1 || !strings.Contains(warns[0], "github.com/gone/away") {
		t.Fatalf("warns = %v, want the stale entry", warns)
	}
}

// The note of a linked line names a direct require after "via": a line
// copied or generated with a module that go.mod does not require fails.
func TestLinkedEntryNamesADirectRequire(t *testing.T) {
	al, err := parseAllowlist(strings.NewReader(
		"linked github.com/gobwas/glob T # via github.com/open-policy-agent/opa\n" +
			"linked github.com/x/y T # via k8s.io/apimachinery (not required)\n" +
			"linked github.com/x/z T # via (see opa)\n"))
	if err != nil {
		t.Fatal(err)
	}
	errs, _ := linkedProblems(al, []string{"github.com/open-policy-agent/opa"},
		[]string{"github.com/gobwas/glob", "github.com/x/y", "github.com/x/z"})
	if len(errs) != 2 || !strings.Contains(errs[0], "github.com/x/y") || !strings.Contains(errs[0], `"k8s.io/apimachinery"`) ||
		!strings.Contains(errs[1], "github.com/x/z") {
		t.Fatalf("errs = %v, want the two lines whose via is not a direct require", errs)
	}
}

func TestRunReportsAnUnreviewedLinkedModule(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "allow.txt"), []byte("go k8s.io/ A\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "plugins"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "plugins", "index.yaml"), []byte("plugins: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stubLinked(t, []string{"k8s.io/utils", "github.com/new/transitive"})
	got, err := run(root, filepath.Join(root, "allow.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !strings.Contains(got[0], `linked module "github.com/new/transitive"`) {
		t.Fatalf("got %v", got)
	}
}

// A go list that fails must fail the gate, never pass it.
func TestRunFailsWhenGoListFails(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "allow.txt"), []byte("go k8s.io/ A\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := linkedModules
	linkedModules = func(string) ([]string, error) { return nil, os.ErrInvalid }
	t.Cleanup(func() { linkedModules = old })
	if _, err := run(root, filepath.Join(root, "allow.txt")); err == nil {
		t.Fatal("run succeeded although go list failed")
	}
}

func TestParseAllowlistLinkedEntries(t *testing.T) {
	for _, src := range []string{
		"linked github.com/x/y A # via k8s.io/api\n", // linked needs tier T
		"go github.com/x/y T # via k8s.io/api\n",     // T is for linked only
		"linked github.com/x/y T\n",                  // names no direct dependency
		"linked github.com/x/y T # because\n",        // names no direct dependency
	} {
		if _, err := parseAllowlist(strings.NewReader(src)); err == nil {
			t.Errorf("parseAllowlist(%q) succeeded, want error", src)
		}
	}
	if _, err := parseAllowlist(strings.NewReader("linked github.com/x/y T # via k8s.io/api\n")); err != nil {
		t.Errorf("a valid linked line: %v", err)
	}
}

// A direct line lets one package of a reviewed module into go.mod, for one
// importer and one binary, under an ADR with a file (ADR-0084).
func TestParseAllowlistDirectEntries(t *testing.T) {
	const good = "direct github.com/x/y/zz T # ADR-0084: imported only by adapters/a, linked only into cmd/c; decode only\n"
	al, err := parseAllowlist(strings.NewReader(good))
	if err != nil {
		t.Fatal(err)
	}
	if e := al[0]; e.importer != "adapters/a" || e.binary != "cmd/c" {
		t.Errorf("entry = %+v", e)
	}
	for _, src := range []string{
		strings.Replace(good, " T ", " A ", 1),
		strings.Replace(good, "imported only by adapters/a, ", "", 1),
		strings.Replace(good, ", linked only into cmd/c", "", 1),
		strings.Replace(good, "/zz T", "/ T", 1), // a subtree
		"direct github.com/x/y/zz T\n",
	} {
		if _, err := parseAllowlist(strings.NewReader(src)); err == nil {
			t.Errorf("parseAllowlist(%q) succeeded, want error", src)
		}
	}
	root := t.TempDir()
	if got := adrProblems(root, filepath.Join(root, "allow.txt"), al); len(got) != 1 || !strings.Contains(got[0], "ADR-0084") {
		t.Errorf("an ADR with no file passes: %v", got)
	}
	al[0].note = " imported only by adapters/a, linked only into cmd/c"
	if got := adrProblems(root, filepath.Join(root, "allow.txt"), al); len(got) != 1 {
		t.Errorf("a direct entry with no ADR passes: %v", got)
	}
}

func TestDirectEntryIsOnePackageOneImporterOneBinary(t *testing.T) {
	al, err := parseAllowlist(strings.NewReader(
		"direct github.com/x/y/zz T # ADR-0084: imported only by adapters/a, linked only into cmd/c\n"))
	if err != nil {
		t.Fatal(err)
	}
	const mod, pkg = "github.com/x/y", "github.com/x/y/zz"
	ours := func(imports ...string) goPackage {
		return goPackage{module: "example.com/m", main: true, imports: imports}
	}
	good := map[string]goPackage{
		"example.com/m/cmd/c":      ours("example.com/m/adapters/a"),
		"example.com/m/cmd/server": ours("example.com/m/adapters/b"),
		"example.com/m/adapters/a": ours(pkg),
		"example.com/m/adapters/b": ours("github.com/other/dep"),
		"github.com/other/dep":     {module: "github.com/other/dep", imports: []string{mod + "/flate"}}, // a dependency's own use
		mod + "/flate":             {module: mod},
		mod + "/s2":                {module: mod},
		pkg:                        {module: mod, imports: []string{mod + "/internal"}},
	}
	for m, want := range map[string]bool{mod: true, "github.com/x/yy": false, "github.com/x": false, mod + "/s2": false, pkg: false} {
		if got := al.allowsDirect(good, m); got != want {
			t.Errorf("a require of %s passes = %v, want %v", m, got, want)
		}
	}
	with := func(from, to string) map[string]goPackage {
		g := maps.Clone(good)
		p := g[from]
		p.imports = append(slices.Clone(p.imports), to)
		g[from] = p
		return g
	}
	for _, tc := range []struct {
		name  string
		graph map[string]goPackage
		want  []string // one problem each, naming this
	}{
		{"as listed", good, nil},
		{"another importer", with("example.com/m/adapters/b", pkg), []string{"adapters/b imports", "cmd/server links"}},
		{"another package", with("example.com/m/adapters/a", mod+"/s2"), []string{"adapters/a imports " + mod + "/s2"}},
		{"another binary", with("example.com/m/cmd/server", "example.com/m/adapters/a"), []string{"cmd/server links"}},
		{"another binary through a dependency", with("github.com/other/dep", pkg), []string{"cmd/server links"}},
	} {
		got, warns := directProblems(al, tc.graph)
		if len(got) != len(tc.want) || len(warns) != 0 {
			t.Errorf("%s: %q (warnings %q), want %d problems", tc.name, got, warns, len(tc.want))
			continue
		}
		for i, w := range tc.want {
			if !strings.Contains(got[i], w) {
				t.Errorf("%s: %q, want it to say %q", tc.name, got[i], w)
			}
		}
	}
	if errs, warns := directProblems(al, nil); len(errs) != 0 || len(warns) != 1 {
		t.Errorf("an unused line: errors %q, warnings %q; want one warning", errs, warns)
	}
}

// The real import graph has this repository's binaries, and the packages of
// its dependencies.
func TestImportGraphAgainstThisRepository(t *testing.T) {
	graph, err := importGraph(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"cigua", "cigua-guard", "cigua-operator", "cigua-worker", "cigua-broker"} {
		if p := graph["github.com/ayege/cigua/cmd/"+c]; !p.main || len(p.imports) == 0 {
			t.Errorf("cmd/%s: %+v", c, p)
		}
	}
	if p := graph["google.golang.org/grpc"]; p.main || p.module != "google.golang.org/grpc" {
		t.Errorf("grpc: %+v", p)
	}
}

// The real call, against this repository: the guard links modules, none of
// them is the main module, and the list is sorted and has no duplicates.
//
// It lists what the release platforms link, whatever the host sets: with GOOS,
// GOARCH and GOFLAGS set to something else, it still has
// github.com/prometheus/procfs, which only a linux build links.
func TestLinkedModulesAgainstThisRepository(t *testing.T) {
	t.Setenv("GOOS", "windows")
	t.Setenv("GOARCH", "386")
	t.Setenv("GOFLAGS", "-tags=maturitygate_none")
	mods, err := linkedModules(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(mods, "github.com/prometheus/procfs") {
		t.Errorf("github.com/prometheus/procfs is missing: the list followed the host's GOOS, not linux (%v)", mods)
	}
	if len(mods) < 10 {
		t.Fatalf("only %d linked modules: %v", len(mods), mods)
	}
	for i, m := range mods {
		if m == "github.com/ayege/cigua" {
			t.Error("the main module is listed")
		}
		if i > 0 && mods[i-1] >= m {
			t.Errorf("not sorted and unique at %q", m)
		}
	}
}

// The feature map's plugin column agrees with the plugin index (ADR-0079).
func TestFeatureMapAgreesWithTheIndex(t *testing.T) {
	index := []pluginrt.IndexEntry{{Name: "coraza-crs", Status: "reference"}, {Name: "granite-guardian", Status: "candidate"},
		{Name: "llm-guard", Status: "rejected"}, {Name: "llamafirewall", Status: "rejected"}}
	row := func(cell string) string {
		return "| # | Module | Features | Core | Plugins |\n|---|---|---|---|---|\n| M2 | **Runtime** | x | y | " + cell + " |\n"
	}
	for cell, want := range map[string]int{
		"**Shipped:** `coraza-crs`. **Candidates meeting the bar:** `granite-guardian`. **Compared, not admitted (bring your own possible, ADR-0079):** LLM Guard (`llm-guard`), Prompt Guard 2": 0,
		"Coraza, LLM Guard":                           1, // a rejected tool with no part
		"**Shipped:** `coraza-crs`, LlamaFirewall":    1, // a rejected tool shipped
		"**Candidates meeting the bar:** `llm-guard`": 1,
		"**Shipped:** `granite-guardian`":             1, // a candidate is not shipped
		"**Shipped:** `my-own`":                       0, // not in the index: not this check's
		"LLM Guardrails":                              0, // a longer word is another name
	} {
		if got := planProblems("fm.md", row(cell), index); len(got) != want {
			t.Errorf("%q: %v, want %d problems", cell, got, want)
		}
	}
	// A row that is not a module row is not read.
	if got := planProblems("fm.md", "| 5 | Agent | x | y | AlignmentCheck plugin |\n", index); len(got) != 0 {
		t.Errorf("roadmap row read: %v", got)
	}
}

// The repository's feature map and the design skill pass the check.
func TestRepositoryFeatureMap(t *testing.T) {
	index, err := pluginrt.LoadIndex("../../plugins/index.yaml")
	if err != nil {
		t.Fatal(err)
	}
	got, err := featureMapProblems("../..", index)
	if err != nil || len(got) != 0 {
		t.Fatalf("%v %v", got, err)
	}
}
