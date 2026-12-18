package inventory

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

func TestPackageFromCommand(t *testing.T) {
	for _, c := range []struct {
		cmd  string
		args []string
		want domain.PackageRef
		ok   bool
	}{
		{"npx", []string{"-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "/tmp"}, domain.PackageRef{Ecosystem: "npm", Name: "@modelcontextprotocol/server-filesystem", Version: "2025.8.21"}, true},
		{"npx", []string{"mcp-remote@latest", "https://x"}, domain.PackageRef{Ecosystem: "npm", Name: "mcp-remote"}, true},
		{"/usr/local/bin/npx", []string{"--yes", "--package=mcp-remote@0.1.15", "mcp-remote"}, domain.PackageRef{Ecosystem: "npm", Name: "mcp-remote", Version: "0.1.15"}, true},
		{"npx @playwright/mcp@^0.0.30", nil, domain.PackageRef{Ecosystem: "npm", Name: "@playwright/mcp"}, true},
		{"pnpm", []string{"dlx", "fastmcp@3.1.0"}, domain.PackageRef{Ecosystem: "npm", Name: "fastmcp", Version: "3.1.0"}, true},
		{"npm", []string{"create", "@acme/mcp@1.2.0"}, domain.PackageRef{Ecosystem: "npm", Name: "@acme/create-mcp", Version: "1.2.0"}, true}, // B416
		{"uvx", []string{"mcp-server-git==2025.1.14", "--repository", "."}, domain.PackageRef{Ecosystem: "PyPI", Name: "mcp-server-git", Version: "2025.1.14"}, true},
		{"uvx", []string{"--from", "mcp-server-fetch@0.6.2", "mcp-server-fetch"}, domain.PackageRef{Ecosystem: "PyPI", Name: "mcp-server-fetch", Version: "0.6.2"}, true},
		{"uv", []string{"tool", "run", "mcp-server-time"}, domain.PackageRef{Ecosystem: "PyPI", Name: "mcp-server-time"}, true},
		{"pipx", []string{"run", "fastmcp[cli]==2.3.0"}, domain.PackageRef{Ecosystem: "PyPI", Name: "fastmcp", Version: "2.3.0"}, true},
		{"uv", []string{"run", "server.py"}, domain.PackageRef{}, false},
		{"docker", []string{"run", "-i", "mcp/github"}, domain.PackageRef{}, false},
		{"python", []string{"-m", "server"}, domain.PackageRef{}, false},
		{"", nil, domain.PackageRef{}, false},
		// B333: the scanner's launcher unwrapping and runner table (B224).
		{"npm", []string{"exec", "--yes", "--", "mcp-remote@0.1.15"}, domain.PackageRef{Ecosystem: "npm", Name: "mcp-remote", Version: "0.1.15"}, true},
		{"npm.cmd", []string{"--prefix", "/srv/app", "x", "fastmcp@3.1.0"}, domain.PackageRef{Ecosystem: "npm", Name: "fastmcp", Version: "3.1.0"}, true},
		{"bun", []string{"x", "@playwright/mcp"}, domain.PackageRef{Ecosystem: "npm", Name: "@playwright/mcp"}, true},
		{"yarn", []string{"dlx", "fastmcp@3.1.0"}, domain.PackageRef{Ecosystem: "npm", Name: "fastmcp", Version: "3.1.0"}, true},
		{`C:\Windows\System32\cmd.exe`, []string{"/c", "npx", "-y", "mcp-remote@0.1.15"}, domain.PackageRef{Ecosystem: "npm", Name: "mcp-remote", Version: "0.1.15"}, true},
		{"bash", []string{"-lc", "cd /srv && uvx mcp-server-git==2025.1.14"}, domain.PackageRef{Ecosystem: "PyPI", Name: "mcp-server-git", Version: "2025.1.14"}, true},
		{"env", []string{"NODE_ENV=production", "NPX.CMD", "-y", "mcp-remote"}, domain.PackageRef{Ecosystem: "npm", Name: "mcp-remote"}, true},
		{"powershell", []string{"-EncodedCommand", "bgBwAHgAIAAtAHkAIABzAG8AbQBlAC0AbQBjAHAAQAAxAC4AMgAuADMA"}, domain.PackageRef{Ecosystem: "npm", Name: "some-mcp", Version: "1.2.3"}, true},
		// -p names the package for npx; for uvx it is --python, and --from names the package.
		{"uvx", []string{"-p", "3.12", "--from", "mcp-server-fetch==0.6.2", "mcp-server-fetch"}, domain.PackageRef{Ecosystem: "PyPI", Name: "mcp-server-fetch", Version: "0.6.2"}, true},
		{"npm", []string{"run", "start"}, domain.PackageRef{}, false},
		{"pnpm", []string{"exec", "some-mcp"}, domain.PackageRef{}, false},
		// B419: a runner's own value flags, from the launch reader's table.
		{"npx", []string{"--loglevel", "warn", "-y", "mcp-remote@0.1.15"}, domain.PackageRef{Ecosystem: "npm", Name: "mcp-remote", Version: "0.1.15"}, true},
		{"npm", []string{"init", "--scope", "@acme", "mcp@1.2.0"}, domain.PackageRef{Ecosystem: "npm", Name: "create-mcp", Version: "1.2.0"}, true},
		{"uvx", []string{"--prerelease", "allow", "mcp-server-git==2025.1.14"}, domain.PackageRef{Ecosystem: "PyPI", Name: "mcp-server-git", Version: "2025.1.14"}, true},
	} {
		got, ok := PackageFromCommand(c.cmd, c.args)
		if ok != c.ok || got != c.want {
			t.Errorf("PackageFromCommand(%q, %v) = %+v %v, want %+v", c.cmd, c.args, got, ok, c.want)
		}
	}
}

func TestFilesystemPackages(t *testing.T) {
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
	write("requirements.txt", "# deps\nlangchain-community==0.2.5  # pinned\nrequests==2.0\n-r other.txt\nTransformers>=4.0\n")
	write("svc/pyproject.toml", "[project]\ndependencies = [\"vllm==0.6.0\", \"numpy\"]\nlicense = \"Apache-2.0\"\n")
	write("svc/uv.lock", "[[package]]\nname = \"mlflow\"\nversion = \"2.9.0\"\n\n[package.metadata]\nname = \"ignored\"\n\n[[package]]\nname = \"left-pad\"\nversion = \"1\"\n")
	write("web/package.json", `{"dependencies":{"@modelcontextprotocol/sdk":"1.10.0","openai":"^4.0.0","react":"18.0.0"}}`)
	write("web/package-lock.json", `{"packages":{"":{},"node_modules/@modelcontextprotocol/sdk":{"version":"1.10.0"},"node_modules/a/node_modules/ai":{"version":"3.0.1"}}}`)
	write(".vscode/mcp.json", `{"servers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem@0.6.0","."]}}}`)

	watch := []domain.PackageRef{
		{Ecosystem: "PyPI", Name: "langchain-community"}, {Ecosystem: "PyPI", Name: "transformers"},
		{Ecosystem: "PyPI", Name: "vllm"}, {Ecosystem: "PyPI", Name: "mlflow"},
		{Ecosystem: "npm", Name: "@modelcontextprotocol/sdk"}, {Ecosystem: "npm", Name: "openai"}, {Ecosystem: "npm", Name: "ai"},
	}
	as, err := (&Filesystem{Root: root, Watch: watch}).Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, a := range as {
		got[a.Location] = a.Properties["ecosystem"] + " " + a.Properties["package"] + "@" + a.Properties["version"]
	}
	want := map[string]string{
		"requirements.txt#langchain-community":            "PyPI langchain-community@0.2.5",
		"requirements.txt#Transformers":                   "PyPI Transformers@",
		"svc/pyproject.toml#vllm":                         "PyPI vllm@0.6.0",
		"svc/uv.lock#mlflow":                              "PyPI mlflow@2.9.0",
		"web/package.json#@modelcontextprotocol/sdk":      "npm @modelcontextprotocol/sdk@1.10.0",
		"web/package.json#openai":                         "npm openai@",
		"web/package-lock.json#@modelcontextprotocol/sdk": "npm @modelcontextprotocol/sdk@1.10.0",
		"web/package-lock.json#ai":                        "npm ai@3.0.1",
		".vscode/mcp.json#fs":                             "npm @modelcontextprotocol/server-filesystem@0.6.0",
	}
	for loc, w := range want {
		if got[loc] != w {
			t.Errorf("%s = %q, want %q", loc, got[loc], w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("unexpected assets: %v", got)
	}
	// Without a watchlist, manifests are not inventoried (generic SCA is out of scope).
	as, _ = (&Filesystem{Root: root}).Discover(context.Background())
	if len(as) != 1 {
		t.Fatalf("no watchlist: %d assets", len(as))
	}
}
