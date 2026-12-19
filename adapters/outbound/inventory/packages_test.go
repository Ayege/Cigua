package inventory

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/app"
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

// TestMCPLaunchEveryReadingIsMatched (B419 audit): when a runner flag the
// table lacks may or may not take a value, the inventory lists every
// package the launch may run, so an advisory on the one the author put
// second is still matched (npx --fetch-retries 3 evil-pkg runs evil-pkg).
func TestMCPLaunchEveryReadingIsMatched(t *testing.T) {
	for _, c := range []struct {
		cmd  string
		args []string
		want []string
	}{
		{"npx", []string{"--fetch-retries", "3", "evil-pkg"}, []string{"3", "evil-pkg"}},
		{"npx", []string{"-c", "npx evil-pkg", "lodash"}, []string{"lodash", "evil-pkg"}},
		{"npx", []string{"-y", "mcp-remote@0.1.15"}, []string{"mcp-remote"}},
		// B415: the packages installed beside the one a launch runs.
		{"uvx", []string{"--with", "evil-pkg", "mcp-server-fetch"}, []string{"mcp-server-fetch", "evil-pkg"}},
		{"uvx", []string{"-wevil-pkg,other==1", "mcp-server-fetch"}, []string{"mcp-server-fetch", "evil-pkg", "other"}},
		{"uv", []string{"run", "--with=evil-pkg", "server.py"}, []string{"evil-pkg"}},
		{"sh", []string{"-c", "uv run --with evil-pkg server.py"}, []string{"evil-pkg"}},
		{"npm", []string{"init", "-p", "evil-pkg", "foo"}, []string{"create-foo", "evil-pkg"}},
		// B561: a launch behind a reserved word, an assignment or a command
		// substitution of a shell line.
		{"sh", []string{"-c", "if true; then npx -y evil-pkg; fi"}, []string{"evil-pkg"}},
		{"sh", []string{"-c", "FOO=1 uvx evil-pkg"}, []string{"evil-pkg"}},
		{"sh", []string{"-c", `echo "$(npx -y evil-pkg)"`}, []string{"evil-pkg"}},
		{"bash", []string{"-c", "echo `npx -y evil-pkg`"}, []string{"evil-pkg"}},
		{"bash", []string{"-c", "--", "npx -y evil-pkg"}, []string{"evil-pkg"}},
		{"bash", []string{"-c", "-e", "uvx evil-pkg"}, []string{"evil-pkg"}},
		{"sh", []string{"-c", "-o", "pipefail", "--", "npx -y evil-pkg"}, []string{"evil-pkg"}},
		{"stdbuf", []string{"-oL", "npx", "-y", "evil-pkg"}, []string{"evil-pkg"}},
		{"eval", []string{"npx -y evil-pkg"}, []string{"evil-pkg"}},
		{"xargs", []string{"uvx", "evil-pkg"}, []string{"evil-pkg"}},
		{"cmd", []string{"/c", "start", "npx", "-y", "evil-pkg"}, []string{"evil-pkg"}},
		{"cmd", []string{"/c", "if 1==1 npx -y evil-pkg"}, []string{"evil-pkg"}},
		{"powershell", []string{"-Command", "iex 'npx -y evil-pkg'"}, []string{"evil-pkg"}},
		{"pwsh", []string{"-Command", "Start-Process npx -ArgumentList '-y evil-pkg'"}, []string{"evil-pkg"}},
		{"bash", []string{"-oc", "pipefail", "npx -y evil-pkg"}, []string{"evil-pkg"}},
		{"zsh", []string{"-c", "-O", "npx -y evil-pkg", "echo hi"}, []string{"evil-pkg"}},
		{"strace", []string{"-o", "npx", "npx", "-y", "evil-pkg"}, []string{"npx", "evil-pkg"}},
		{"cmd", []string{"/c", `start "npx" npx -y evil-pkg`}, []string{"npx", "evil-pkg"}},
		{"echo", []string{"npx", "evil-pkg"}, []string{"evil-pkg"}},
		{"echo", []string{"--name=npx", "evil-pkg"}, nil},
		{"cat", []string{"/srv/npx/evil-pkg"}, nil},
		{"curl", []string{"https://npx.example.com/evil-pkg"}, nil},
	} {
		var got []string
		refs, _ := PackagesFromCommand(c.cmd, c.args)
		for _, p := range refs {
			got = append(got, p.Name)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s %v: %q, want %q", c.cmd, c.args, got, c.want)
		}
	}
	root := t.TempDir()
	cfg := `{"mcpServers":{"x":{"command":"npx","args":["--fetch-retries","3","evil-pkg"]}}}`
	if err := os.WriteFile(filepath.Join(root, ".mcp.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	as, err := (&Filesystem{Root: root}).Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	adv := domain.Advisory{ID: "MAL-1", Malicious: true, Affected: []domain.AffectedPackage{{Ecosystem: "npm", Name: "evil-pkg"}}}
	if !slices.ContainsFunc(app.PackagesOf(as), func(p domain.PackageRef) bool { return p.Name == "evil-pkg" }) {
		t.Errorf("evil-pkg is not among the packages to query: %+v", app.PackagesOf(as))
	}
	var mal []string
	for _, a := range app.MatchAdvisories(as, []domain.Advisory{adv}) {
		if a.Kind == domain.AssetMCPServer {
			mal = append(mal, a.Properties[app.PropMaliciousID])
		}
	}
	if !slices.Equal(mal, []string{"MAL-1"}) {
		t.Errorf("malicious advisories %q, want [MAL-1]", mal)
	}
}

// TestMCPWithPackageIsMatched (B415): a package a launch installs beside
// the one it runs (uvx --with) is listed, so a malicious advisory on it is
// matched, and the server stays listed under the package it runs.
func TestMCPWithPackageIsMatched(t *testing.T) {
	root := t.TempDir()
	cfg := `{"mcpServers":{"x":{"command":"uvx","args":["--with","evil-pkg","mcp-server-fetch"]}}}`
	if err := os.WriteFile(filepath.Join(root, ".mcp.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	as, err := (&Filesystem{Root: root}).Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(as) != 1 || as[0].Properties[app.PropPackage] != "mcp-server-fetch" {
		t.Fatalf("the server is listed under the package it runs: %+v", as)
	}
	adv := domain.Advisory{ID: "MAL-2", Malicious: true, Affected: []domain.AffectedPackage{{Ecosystem: "PyPI", Name: "evil-pkg"}}}
	got := app.MatchAdvisories(as, []domain.Advisory{adv})
	if len(got) != 1 || got[0].Properties[app.PropMaliciousID] != "MAL-2" {
		t.Errorf("evil-pkg is not matched: %+v", got)
	}
}

// TestMCPLaunchUnreadIsMarked (B561): a server whose launch line has more
// commands than the reader follows is listed with launch_unread, and the
// packages it did read; one within the limit is not marked.
func TestMCPLaunchUnreadIsMarked(t *testing.T) {
	root := t.TempDir()
	long := strings.Repeat("true; ", 40) + "npx -y evil-pkg"
	cfg := `{"mcpServers":{"long":{"command":"sh","args":["-c",` + strconv.Quote(long) + `]},` +
		`"short":{"command":"sh","args":["-c","true; npx -y evil-pkg"]}}}`
	if err := os.WriteFile(filepath.Join(root, ".mcp.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	as, err := (&Filesystem{Root: root}).Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, a := range as {
		got[a.Name] = a.Properties[app.PropLaunchUnread] + "|" + a.Properties[app.PropPackage]
	}
	if got["long"] != "true|" || got["short"] != "|evil-pkg" {
		t.Errorf("assets %v, want long unread with no package, short read", got)
	}
}
