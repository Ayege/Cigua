package inventory

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// The inventory reads MCP configs with the agent-config scanner's reader:
// Claude Code's per-project servers in ~/.claude.json and VS Code's
// mcp.json with comments are listed as the scanner sees them.
func TestFilesystemMCPServers(t *testing.T) {
	root := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(".claude.json", `{"numStartups":3,"projects":{"/home/dev/app":{"allowedTools":[],"mcpServers":{"stripe":{"type":"http","url":"https://mcp.stripe.com"}}},`+
		`"/home/dev/other":{"mcpServers":{"db":{"command":"npx","args":["-y","db-mcp@1.2.0"],"env":{"TOKEN":"ghp_0123456789abcdef0123456789abcdef0123"}}}}},`+
		`"mcpServers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem@0.6.0"]}}}`)
	write(".vscode/mcp.json", "{\n  // GitHub\n  \"servers\": {\"gh\": {\"type\": \"http\", \"url\": \"https://api.githubcopilot.com/mcp/\"},},\n}")
	as, err := (&Filesystem{Root: root}).Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]map[string]string{}
	for _, a := range as {
		if a.Kind == domain.AssetMCPServer {
			got[a.Location] = a.Properties
		}
	}
	for loc, want := range map[string]map[string]string{
		".claude.json#stripe": {"transport": "http", "url": "https://mcp.stripe.com"},
		".claude.json#db":     {"transport": "stdio", "package": "db-mcp", "version": "1.2.0", "secrets_in_config": "true"},
		".claude.json#fs":     {"transport": "stdio", "package": "@modelcontextprotocol/server-filesystem", "secrets_in_config": "false"},
		".vscode/mcp.json#gh": {"transport": "http", "url": "https://api.githubcopilot.com/mcp/", "config": ".vscode/mcp.json"},
	} {
		for k, v := range want {
			if got[loc][k] != v {
				t.Errorf("%s: %s = %q, want %q (asset %v)", loc, k, got[loc][k], v, got[loc])
			}
		}
	}
	if len(got) != 4 {
		t.Errorf("want 4 MCP servers, got %v", got)
	}
}

// TestFilesystemMCPConfigsAsTheScannerReadsThem: the inventory picks
// MCP configs by the agent-config scanner's name list (core/app) and, under
// any other name, by content: JSON or JSONC with a server map, Codex TOML
// and goose YAML. Other JSON, TOML and YAML files list nothing. Expected
// values are hand-built.
func TestFilesystemMCPConfigsAsTheScannerReadsThem(t *testing.T) {
	root := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(".codeium/windsurf/mcp_config.json", `{"mcpServers":{"wind":{"command":"npx","args":["-y","wind-mcp@1.0.0"]}}}`)
	write(".roo/mcp_settings.json", `{"mcpServers":{"roo":{"command":"uvx","args":["roo-mcp==2.0.0"]}}}`)
	write(".gemini/settings.json", `{"theme":"dark","mcpServers":{"gem":{"httpUrl":"https://gem.example/mcp","trust":true}}}`)
	write(".vscode/settings.json", "{\n  // editor\n  \"mcp\": {\"servers\": {\"vs\": {\"command\": \"bunx\", \"args\": [\"vs-mcp\"]}}},\n}")
	write("agents/servers.json", `{"mcpServers":{"any":{"command":"cmd","args":["/c","npx","-y","any-mcp@3.0.0"]}}}`)
	write("agents/escaped.json", `{"mcpServers":{"esc":{"command":"npx","args":["esc-mcp"]}}}`)
	write(".codex/config.toml", "model = \"o4\"\n\n[mcp_servers.docs]\ncommand = \"npx\"\nargs = [\"-y\", \"docs-mcp@4.0.0\"]\n")
	write("goose/config.yaml", "extensions:\n  gh:\n    type: stdio\n    cmd: npx\n    args: [\"-y\", \"gh-mcp@5.0.0\"]\n")
	// Not MCP configs: nothing is listed.
	write("package.json", `{"name":"x","scripts":{"servers":"node s.js"}}`)
	write("openapi.json", `{"openapi":"3.1.0","servers":[{"url":"https://api.example"}]}`)
	write("pyproject.toml", "[project]\nname = \"x\"\n")
	write("deploy/values.yaml", "servers:\n  - a\n  - b\n")
	write("deploy/collector.yaml", "extensions:\n  health_check:\n    endpoint: 0.0.0.0:13133\nservice:\n  extensions: [health_check]\n")
	as, err := (&Filesystem{Root: root}).Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, a := range as {
		if a.Kind == domain.AssetMCPServer {
			got[a.Location] = a.Properties["transport"] + " " + a.Properties["package"] + "@" + a.Properties["version"] + " " + a.Properties["url"]
		}
	}
	want := map[string]string{
		".codeium/windsurf/mcp_config.json#wind": "stdio wind-mcp@1.0.0 ",
		".roo/mcp_settings.json#roo":             "stdio roo-mcp@2.0.0 ",
		".gemini/settings.json#gem":              "http @ https://gem.example/mcp",
		".vscode/settings.json#vs":               "stdio vs-mcp@ ",
		"agents/servers.json#any":                "stdio any-mcp@3.0.0 ",
		"agents/escaped.json#esc":                "stdio esc-mcp@ ",
		".codex/config.toml#docs":                "stdio docs-mcp@4.0.0 ",
		"goose/config.yaml#gh":                   "stdio gh-mcp@5.0.0 ",
	}
	for loc, w := range want {
		if got[loc] != w {
			t.Errorf("%s = %q, want %q", loc, got[loc], w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("unexpected MCP servers: %v", got)
	}
}

// A file that can name a model and is too large to read for one is counted by
// kind. Files that are read, and trees that are skipped, are not counted.
func TestFilesystemCountsWhatItDoesNotRead(t *testing.T) {
	large := strings.Repeat(" ", maxMCPConfig+1)
	tooLarge := func(kind string, n int) []domain.UnreadInput { return []domain.UnreadInput{{Kind: kind, Files: n}} }
	for name, tc := range map[string]struct {
		files map[string]string
		want  []domain.UnreadInput
	}{
		"nothing":          {map[string]string{"README.md": large, "AGENTS.md": "x", "requirements.txt": "openai==1.0\n", "go.sum": large}, nil},
		"read":             {map[string]string{"a.py": "", "nb.ipynb": "{}", "run.sh": "", "Dockerfile": "", "compose.yaml": "services: {}\n", "Modelfile": ""}, nil},
		"large code":       {map[string]string{"a.py": large, "b/c.TS": large, "nb.ipynb": large, "run.sh": large}, tooLarge(unreadSource, 4)},
		"every language":   {everySource(large), tooLarge(unreadSource, len(sourceExt))},
		"dependencies":     {map[string]string{"node_modules/x/i.js": large, ".venv/lib/a.py": large, "vendor/x/x.go": large, ".git/hooks/a.sh": large}, nil},
		"container files":  {map[string]string{"Dockerfile": large, "gpu.Dockerfile": large, "Containerfile": large, "Dockerfile-cpu": large, "Modelfile.chat": large, "x.modelfile": large, "Dockerfile.dockerignore": large, "dockerfile.md": large}, tooLarge(unreadConfig, 6)},
		"other config":     {map[string]string{".env": large, "main.tf": large, "Makefile": large}, tooLarge(unreadConfig, 3)},
		"large YAML":       {map[string]string{"big.yaml": large, "big.json": large}, tooLarge(unreadConfig, 1)},
		"large MCP config": {map[string]string{".claude.json": `{"mcpServers":{"db":{"command":"db-mcp"}},"history":"` + large + `"}`, ".codex/config.toml": large, "data/config.toml": large}, tooLarge(unreadConfig, 2)},
		"order of kinds": {map[string]string{"tests/a.py": `model = "gpt-4o"`, "big.yml": large, "z.go": large},
			[]domain.UnreadInput{{Kind: unreadSource, Files: 1}, {Kind: unreadConfig, Files: 1}, {Kind: unreadTests, Files: 1}}},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			for rel, body := range tc.files {
				p := filepath.Join(root, rel)
				if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			_, got, err := (&Filesystem{Root: root}).DiscoverPartial(context.Background())
			if err != nil || !slices.Equal(got, tc.want) {
				t.Errorf("unread %v (%v), want %v", got, err, tc.want)
			}
		})
	}
}

// A file the source would read and cannot is counted, whatever its format.
func TestFilesystemCountsAConfigurationItCannotOpen(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{".mcp.json", "requirements.txt", "conf.yaml", "data.json"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("x"), 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.ReadFile(filepath.Join(root, ".mcp.json")); err == nil {
		t.Skip("this user can read a file with mode 000")
	}
	watch := []domain.PackageRef{{Ecosystem: "PyPI", Name: "openai"}}
	_, got, err := (&Filesystem{Root: root, Watch: watch}).DiscoverPartial(context.Background())
	if want := []domain.UnreadInput{{Kind: "configuration files too large or not readable", Files: 3}}; err != nil || !slices.Equal(got, want) {
		t.Errorf("unread %v (%v), want %v", got, err, want)
	}
}

// everySource is one file of that text for each extension of sourceExt.
func everySource(text string) map[string]string {
	out := map[string]string{}
	for ext := range sourceExt {
		out["f"+ext] = text
	}
	return out
}

// A directory that cannot be read does not hide the rest of the tree, and the
// source still reports an error, so a store removes nothing it held.
func TestFilesystemGoesOnPastAClosedDirectory(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"a", "closed", "z"} {
		if err := os.Mkdir(filepath.Join(root, d), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, d, "AGENTS.md"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	closed := filepath.Join(root, "closed")
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) }) // #nosec G302 -- a directory, so t.TempDir can remove it
	if _, err := os.ReadDir(closed); err == nil {
		t.Skip("this user can read a directory with mode 000")
	}
	as, _, err := (&Filesystem{Root: root}).DiscoverPartial(context.Background())
	if len(as) != 2 || !errors.Is(err, fs.ErrPermission) {
		t.Errorf("assets %v (%v), want both readable files and the permission error", as, err)
	}
}

// A file that holds MCP servers and names a model is listed for both, and a
// directory or a link with a code file's name is not a file.
func TestFilesystemListsBothKindsOfAFile(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "agent.yaml"), []byte("apiVersion: v1\nkind: ConfigMap\nmcpServers:\n  fs: {command: npx, args: [-y, fs-mcp@1.0.0]}\nmodel: o4-mini\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "pkg.py"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "agent.yaml"), filepath.Join(root, "link.py")); err != nil {
		t.Skip("no symlinks here:", err)
	}
	as, unread, err := (&Filesystem{Root: root}).DiscoverPartial(context.Background())
	if err != nil || len(as) != 2 || as[0].Name != "o4-mini" || as[1].Name != "fs" || len(unread) != 0 {
		t.Errorf("assets %v, unread %v (%v), want the model and the MCP server", as, unread, err)
	}
}

func TestFilesystemTellsModelsFromOtherFiles(t *testing.T) {
	root := t.TempDir()
	for p, body := range map[string]string{
		"chroma/a9/length.bin": "\x00\x01", "target/x/query-cache.bin": "RSIC\x00", "env/site-packages/a.pth": "import os\n",
		"m/pytorch_model.bin": "\x00\x01", "hf/0.bin": "\x00", "hf/tokenizer.json": "{}", "x/renamed.bin": "PK\x03\x04", "x/net.pth": "PK\x03\x04",
		"go.mod": "module a\n\nrequire github.com/openai/openai-go/v3 v3.41.0\n\nrequire (\n\tgithub.com/modelcontextprotocol/go-sdk v1.7.0\n\tgithub.com/spf13/cobra v1.9.0 // indirect\n)\n",
	} {
		q := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(q), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(q, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	as, err := (&Filesystem{Root: root, Watch: []domain.PackageRef{
		{Ecosystem: domain.EcosystemGo, Name: "github.com/openai/openai-go"}, {Ecosystem: domain.EcosystemGo, Name: "github.com/modelcontextprotocol/go-sdk"}}}).Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range as {
		got = append(got, string(a.Kind)+" "+a.Location+" "+a.Properties[app.PropVersion])
	}
	slices.Sort(got)
	want := []string{"model hf/0.bin ", "model m/pytorch_model.bin ", "model x/net.pth ", "model x/renamed.bin ",
		"package go.mod#github.com/modelcontextprotocol/go-sdk 1.7.0", "package go.mod#github.com/openai/openai-go/v3 3.41.0"}
	if !slices.Equal(got, want) {
		t.Errorf("found\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
