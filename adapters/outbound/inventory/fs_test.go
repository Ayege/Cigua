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
