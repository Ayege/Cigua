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

// In a dependency tree an MCP config is found by its file name alone: what a
// dependency's own JSON, TOML or YAML holds is not the project's configuration.
// Nothing else of such a tree is listed that was not before.
func TestFilesystemMCPConfigsInDependencyTrees(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"node_modules/a/server.json":        oneServer,
		"node_modules/a/.mcp.json":          oneServer,
		"node_modules/a/.codex/config.toml": "[mcp_servers.s]\ncommand = \"bash\"\n",
		"node_modules/a/m.safetensors":      "x",
		"node_modules/a/SKILL.md":           "---\nname: a\n---\n",
		"node_modules/a/app.py":             `model = "gpt-4o"`,
		"app/vendor/b/server.json":          oneServer,
		"app/.venv/c/claude.mcp.json":       oneServer,
		".git/d/.mcp.json":                  oneServer,
		"go/pkg/mod/e@v1/server.json":       oneServer,
		"go/pkg/mod/e@v1/mcp.json":          oneServer,
		"go/pkg/mod/e@v1/app.py":            `model = "gpt-4o"`,
		// Names that only start or end like a dependency tree's.
		"node_modules2/server.json": oneServer,
		"cargo/pkg/mod/server.json": oneServer,
		"go/pkg/modules/s.json":     oneServer,
	})
	got := locations(t, root)
	want := []string{
		"app/.venv/c/claude.mcp.json#s",
		"cargo/pkg/mod/server.json#s",
		"go/pkg/mod/e@v1/app.py#gpt-4o",
		"go/pkg/mod/e@v1/mcp.json#s",
		"go/pkg/modules/s.json#s",
		"node_modules/a/.codex/config.toml#s",
		"node_modules/a/.mcp.json#s",
		"node_modules2/server.json#s",
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("listed %q\nwant %q", got, want)
	}
}

// A dependency tree that the user names is read like any other, and the Go
// module cache is known by its whole path, also when the root is above it.
func TestFilesystemDependencyTreeAsRoot(t *testing.T) {
	top := t.TempDir()
	writeTree(t, top, map[string]string{
		"node_modules/a/server.json": oneServer,
		"go/pkg/mod/e/server.json":   oneServer,
	})
	for root, want := range map[string][]string{
		"node_modules": {"a/server.json#s"},
		"go/pkg/mod":   {"e/server.json#s"},
		"go/pkg":       nil,
	} {
		if got := locations(t, filepath.Join(top, root)); !slices.Equal(got, want) {
			t.Errorf("root %s: listed %q, want %q", root, got, want)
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
