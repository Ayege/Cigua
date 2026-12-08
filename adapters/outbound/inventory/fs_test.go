package inventory

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

// The inventory reads MCP configs with the agent-config scanner's reader
// (B133): Claude Code's per-project servers in ~/.claude.json and VS Code's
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

// TestFilesystemMCPConfigsAsTheScannerReadsThem (B328): the inventory picks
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
