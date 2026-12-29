package inventory

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func writeTree(tb testing.TB, root string, files map[string]string) {
	tb.Helper()
	for rel, body := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			tb.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			tb.Fatal(err)
		}
	}
}

func locations(tb testing.TB, root string) []string {
	tb.Helper()
	as, err := (&Filesystem{Root: root}).Discover(context.Background())
	if err != nil {
		tb.Fatal(err)
	}
	var out []string
	for _, a := range as {
		out = append(out, a.Location)
	}
	return out
}

const oneServer = `{"mcpServers": {"s": {"command": "npx", "args": ["-y", "x@1.0.0"]}}}`

// closedDir makes a directory that cannot be read, so a walk that goes into the
// tree around it says so.
func closedDir(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o750) }) // #nosec G302 -- a test directory, removed after
	if _, err := os.ReadDir(dir); err == nil {
		t.Skip("this user reads a directory without permission")
	}
}

// dependencyFiles is what a dependency may ship: MCP configs under their own
// names and under another, and other things the source lists elsewhere.
var dependencyFiles = map[string]string{
	"a/.mcp.json":          oneServer,
	"a/.codex/config.toml": "[mcp_servers.s]\ncommand = \"bash\"\n",
	"a/server.json":        oneServer,
	"a/app.py":             `model = "gpt-4o"`,
}

var dependencyLocations = []string{"a/.codex/config.toml#s", "a/.mcp.json#s", "a/app.py#gpt-4o", "a/server.json#s"}

var dependencyTrees = []string{"node_modules", "vendor", ".venv", "venv", "__pycache__"}

// A dependency tree is not entered: nothing in it is the project's, an MCP
// config under its own name included.
func TestFilesystemSkipsDependencyTrees(t *testing.T) {
	root := t.TempDir()
	for _, tree := range append([]string{".git"}, dependencyTrees...) {
		for rel, body := range dependencyFiles {
			writeTree(t, root, map[string]string{"app/" + tree + "/" + rel: body})
		}
		closedDir(t, filepath.Join(root, "app", tree, "closed"))
	}
	// Names that only start or end like a dependency tree's.
	writeTree(t, root, map[string]string{"node_modules2/s.json": oneServer, "myvendor/s.json": oneServer})
	as, err := (&Filesystem{Root: root}).Discover(context.Background())
	if err != nil {
		t.Errorf("a dependency tree was entered: %v", err)
	}
	var got []string
	for _, a := range as {
		got = append(got, a.Location)
	}
	if want := []string{"myvendor/s.json#s", "node_modules2/s.json#s"}; !slices.Equal(got, want) {
		t.Errorf("listed %q, want %q", got, want)
	}
}

// A dependency tree that the user names is read like any other.
func TestFilesystemDependencyTreeAsRoot(t *testing.T) {
	for _, tree := range dependencyTrees {
		root := filepath.Join(t.TempDir(), tree)
		writeTree(t, root, dependencyFiles)
		if got := locations(t, root); !slices.Equal(got, dependencyLocations) {
			t.Errorf("root %s: listed %q, want %q", tree, got, dependencyLocations)
		}
	}
}

// In the Go module cache an MCP config is found by its file name alone: what a
// module's own JSON, TOML or YAML holds is not the project's configuration.
// The rest is listed as anywhere else. The cache is known by its whole path,
// also when the root is above it, and a tree the user names in it is read like
// any other.
func TestFilesystemGoModuleCache(t *testing.T) {
	top := t.TempDir()
	writeTree(t, top, map[string]string{
		"go/pkg/mod/e@v1/server.json": oneServer,
		"go/pkg/mod/e@v1/mcp.json":    oneServer,
		"go/pkg/mod/e@v1/app.py":      `model = "gpt-4o"`,
		// Names that only start or end like the cache's.
		"cargo/pkg/mod/server.json": oneServer,
		"go/pkg/modules/s.json":     oneServer,
	})
	for root, want := range map[string][]string{
		"":                {"cargo/pkg/mod/server.json#s", "go/pkg/mod/e@v1/app.py#gpt-4o", "go/pkg/mod/e@v1/mcp.json#s", "go/pkg/modules/s.json#s"},
		"go/pkg":          {"mod/e@v1/app.py#gpt-4o", "mod/e@v1/mcp.json#s", "modules/s.json#s"},
		"go/pkg/mod":      {"e@v1/app.py#gpt-4o", "e@v1/mcp.json#s", "e@v1/server.json#s"},
		"go/pkg/mod/e@v1": {"app.py#gpt-4o", "mcp.json#s", "server.json#s"},
	} {
		if got := locations(t, filepath.Join(top, root)); !slices.Equal(got, want) {
			t.Errorf("root %q: listed %q, want %q", root, got, want)
		}
	}
}

// The list is in the order of the walk, and a file's servers by name, however
// the files are read.
func TestFilesystemOrderIsStable(t *testing.T) {
	root := t.TempDir()
	files, want := map[string]string{}, []string(nil)
	for i := range 100 {
		rel := fmt.Sprintf("d%03d/c.json", i)
		files[rel] = `{"mcpServers": {"b": {"command": "x"}, "c": {"command": "x"}, "a": {"command": "x"}}}`
		want = append(want, rel+"#a", rel+"#b", rel+"#c")
		model := fmt.Sprintf("d%03d/m.py", i)
		files[model] = `model = "gpt-4o"` + "\n" + strings.Repeat("x = 1\n", i*20%700)
		want = append(want, model+"#gpt-4o")
	}
	writeTree(t, root, files)
	for range 3 {
		if got := locations(t, root); !slices.Equal(got, want) {
			t.Fatalf("listed %q\nwant %q", got, want)
		}
	}
}

// BenchmarkFilesystemTree measures the source on a tree of the shape that
// makes it slow: many source and configuration files, a dependency tree and a
// Go module cache.
func BenchmarkFilesystemTree(b *testing.B) {
	root := b.TempDir()
	files := map[string]string{}
	code := strings.Repeat("def f(x):\n    return client.create(model=x)\n", 200)
	data := `{"name": "x", "items": [` + strings.Repeat(`{"servers": 1},`, 200) + `{}]}`
	for i := range 1000 {
		files[fmt.Sprintf("src/p%d/m%d.py", i%40, i)] = code
		files[fmt.Sprintf("go/pkg/mod/p%d/c%d.json", i%40, i)] = data
		files[fmt.Sprintf("node_modules/p%d/c%d.json", i%40, i)] = data
	}
	writeTree(b, root, files)
	b.ResetTimer()
	for b.Loop() {
		if _, err := (&Filesystem{Root: root}).Discover(context.Background()); err != nil {
			b.Fatal(err)
		}
	}
}
