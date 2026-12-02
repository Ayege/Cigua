package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thureon/thureon/adapters/inbound/cli"
	"github.com/thureon/thureon/adapters/outbound/intel"
	"github.com/thureon/thureon/catalog"
)

// TestIntelExitCriterion: a repo whose MCP config launches a malicious npm
// package and pins a vulnerable AI framework fails `thureon posture` after
// `thureon intel sync`, with an offline cache and no network beyond the
// (fake) OSV endpoint.
func TestIntelExitCriterion(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Package struct{ Name string } `json:"package"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		res := make([]map[string]any, len(req.Queries))
		for i, q := range req.Queries {
			switch q.Package.Name {
			case "mcp-server-evil":
				res[i] = map[string]any{"vulns": []map[string]string{{"id": "MAL-2026-9", "modified": "2026-11-01T00:00:00Z"}}}
			case "langchain-community":
				res[i] = map[string]any{"vulns": []map[string]string{{"id": "GHSA-test-0001", "modified": "2026-11-01T00:00:00Z"}}}
			default:
				res[i] = map[string]any{}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": res})
	})
	mux.HandleFunc("GET /v1/vulns/MAL-2026-9", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"id":"MAL-2026-9","summary":"Malicious code in mcp-server-evil (npm)","modified":"2026-11-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"mcp-server-evil"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`))
	})
	mux.HandleFunc("GET /v1/vulns/GHSA-test-0001", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"id":"GHSA-test-0001","summary":"RCE","modified":"2026-11-01T00:00:00Z","database_specific":{"severity":"CRITICAL"},"affected":[{"package":{"ecosystem":"PyPI","name":"langchain-community"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0.2.9"}]}]}]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, ".mcp.json"), []byte(`{"mcpServers":{"evil":{"command":"npx","args":["-y","mcp-server-evil"]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "requirements.txt"), []byte("langchain-community==0.2.5\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cache := t.TempDir()
	run := func(args ...string) (int, string) {
		var out bytes.Buffer
		env := &cli.Env{Out: &out, Err: &out, Version: "test", Catalog: catalog.Default(), Getenv: func(k string) string {
			if k == "THUREON_INTEL_DIR" {
				return cache
			}
			return ""
		}}
		return newApp().Run(context.Background(), env, args), out.String()
	}

	code, out := run("posture", "--path", repo, "--fail-on", "high")
	if !strings.Contains(out, "thureon intel sync") || strings.Contains(out, "TH-POS-013") {
		t.Fatalf("before sync: exit %d\n%s", code, out)
	}
	report := filepath.Join(t.TempDir(), "intel.md")
	if code, out := run("intel", "sync", "--no-watchlist", "--path", repo, "--osv-url", srv.URL, "--report", report); code != 0 || !strings.Contains(out, "2 new") {
		t.Fatalf("sync: exit %d\n%s", code, out)
	}
	if b, _ := os.ReadFile(report); !strings.Contains(string(b), "**malicious**") {
		t.Fatalf("report:\n%s", b)
	}
	code, out = run("posture", "--path", repo, "--fail-on", "high")
	if code != 1 {
		t.Fatalf("after sync: exit %d, want 1\n%s", code, out)
	}
	for _, want := range []string{"TH-POS-013", "mcp-server-evil", "TH-POS-012", "GHSA-test-0001"} {
		if !strings.Contains(out, want) {
			t.Errorf("posture output missing %s:\n%s", want, out)
		}
	}
	if code, out := run("intel", "list", "--malicious"); code != 0 || !strings.Contains(out, "MAL-2026-9") || strings.Contains(out, "GHSA-test") {
		t.Fatalf("list: exit %d\n%s", code, out)
	}
}

// `intel sync --names-list` fills the registry-name snapshot the guard uses
// for TH-CODE-004, without any advisory query.
func TestIntelSyncNames(t *testing.T) {
	cache := t.TempDir()
	list := filepath.Join(t.TempDir(), "pypi.txt")
	if err := os.WriteFile(list, []byte("requests\nnumpy\nlangchain\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (int, string) {
		var out bytes.Buffer
		env := &cli.Env{Out: &out, Err: &out, Version: "test", Catalog: catalog.Default(), Getenv: func(k string) string {
			if k == "THUREON_INTEL_DIR" {
				return cache
			}
			return ""
		}}
		return newApp().Run(context.Background(), env, args), out.String()
	}
	if code, out := run("intel", "sync", "--no-watchlist", "--names-list", "PyPI="+list, "--names-min", "2"); code != 0 || !strings.Contains(out, "names: PyPI 3") {
		t.Fatalf("names sync: exit %d\n%s", code, out)
	}
	if code, out := run("intel", "sync", "--no-watchlist", "--names-list", "PyPI="+list); code != 0 || !strings.Contains(out, "expected at least 1000") {
		t.Fatalf("a list below the floor must be reported and keep the previous snapshot: exit %d\n%s", code, out)
	}
	x := &intel.NameIndex{Dir: cache}
	if err := x.Load(); err != nil {
		t.Fatal(err)
	}
	if e, cov := x.Lookup("PyPI", "numpy"); !e || !cov {
		t.Fatal("numpy missing from the snapshot")
	}
	if code, _ := run("intel", "sync", "--names", "cargo"); code != 2 {
		t.Fatal("unknown registry must be refused")
	}
}
