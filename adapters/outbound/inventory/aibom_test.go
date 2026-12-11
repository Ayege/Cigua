package inventory

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	appsv1 "k8s.io/api/apps/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/ayege/cigua/adapters/outbound/sys"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// B272: Cisco AI BOM and k8s-aibom output (fixtures written from their
// documented formats, testdata/aibom/README.md) become assets located as
// Cigua's own sources locate the same things; a model the code calls by
// name, without a storage URI, is an endpoint.
func TestAIBOM(t *testing.T) {
	as, err := (&AIBOM{Paths: []string{"testdata/aibom"}}).Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]domain.Asset{}
	for _, a := range as {
		by[string(a.Kind)+" "+a.Location] = a
	}
	for _, c := range []struct {
		key, source string
		props       map[string]string
	}{
		{"endpoint app/agent.py#gpt-4o", producerCisco, map[string]string{"framework": "openai", "file": "app/agent.py", "line": "12"}},
		{"model serve/load.py#llama-3.1-8b", producerCisco, map[string]string{"storage_uri": "hf://meta-llama/Llama-3.1-8B"}},
		{"agent app/agent.py#support_agent", producerCisco, map[string]string{"framework": "langgraph"}},
		{"mcp_server .mcp.json#github", producerCisco, map[string]string{"transport": "stdio", "secrets_in_config": "true"}},
		{"dataset pipelines/train.py#s3://acme-train/support", producerCisco, nil},
		{"skill skills/pdf-tools", producerCisco, map[string]string{"trust": "unknown"}},
		{"model team-a/model/ggml-org/gemma-3-1b-it-GGUF", producerK8s, map[string]string{"namespace": "team-a", "used_by": "team-a/deployment/chat",
			"confidence": "inferred", "identity_confidence": "claimed", "evidence": "env_var spec.template.spec.containers[0].env[0](HF_MODEL_ID)"}},
		{"endpoint team-a/deployment/chat", producerK8s, map[string]string{"workload": "Deployment", "aibom_category": "inference", "models": "ggml-org/gemma-3-1b-it-GGUF"}},
	} {
		a, ok := by[c.key]
		if !ok {
			t.Errorf("%s: missing from %v", c.key, slices.Collect(maps.Keys(by)))
			continue
		}
		if a.Source != c.source {
			t.Errorf("%s: source %s", c.key, a.Source)
		}
		for k, v := range c.props {
			if a.Properties[k] != v {
				t.Errorf("%s: %s = %q, want %q", c.key, k, a.Properties[k], v)
			}
		}
	}
	if len(as) != 8 {
		t.Errorf("want 8 assets (libraries, trackers and containers are not assets), got %v", slices.Collect(maps.Keys(by)))
	}
}

// B272: app.DiscoverAssets merges what the AI-BOMs and Cigua's own sources
// report about one asset: a k8s-aibom workload with the Kubernetes source's
// Deployment, a cisco-aibom MCP server with the filesystem source's, whose
// secret the tool saw and the filesystem source did not.
func TestAIBOMMergesWithCiguaSources(t *testing.T) {
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	_ = v1alpha1.AddToScheme(s)
	cl := fake.NewClientBuilder().WithScheme(s).WithRuntimeObjects(
		deploy("team-a", "chat", "ghcr.io/ggml-org/llama.cpp:server", map[string]string{"app": "chat"}, func(d *appsv1.Deployment) {})).Build()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".mcp.json"), []byte(`{"mcpServers":{"github":{"command":"github-mcp-server","env":{"TOKEN":"${GITHUB_TOKEN}"}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := (&app.DiscoverAssets{Clock: sys.Clock{}, Sources: []ports.InventorySource{
		&Filesystem{Root: root}, &Kubernetes{Client: cl}, &AIBOM{Paths: []string{"testdata/aibom"}},
	}}).Discover(context.Background())
	if err != nil || len(rep.SourceErrors) != 0 {
		t.Fatal(err, rep.SourceErrors)
	}
	by := map[string]domain.Asset{}
	for _, a := range rep.Assets {
		by[string(a.Kind)+" "+a.Location] = a
	}
	chat := by["endpoint team-a/deployment/chat"]
	if chat.Source != "kubernetes" || chat.Properties["engine"] != "llama.cpp" || chat.Properties["models"] != "ggml-org/gemma-3-1b-it-GGUF" ||
		chat.Properties[app.PropSources] != "k8s-aibom,kubernetes" {
		t.Errorf("workload: %+v", chat)
	}
	gh := by["mcp_server .mcp.json#github"]
	if gh.Source != "filesystem" || gh.Properties["command"] != "github-mcp-server" || gh.Properties["secrets_in_config"] != "true" ||
		gh.Properties[app.PropSources] != "cisco-aibom,filesystem" {
		t.Errorf("MCP server: %+v", gh)
	}
}

// B272 (T257): a BOM that cannot be read is an error and the others still
// count; a BOM from another tool, one that is not CycloneDX, an oversized
// or symlinked file, and a k8s-aibom BOM that names no workload are refused.
func TestAIBOMRefuses(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, c := range []struct{ name, body, want string }{
		{"other.json", `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"tools":{"components":[{"type":"application","name":"syft"}]}}}`, "written by none of"},
		{"spdx.json", `{"spdxVersion":"SPDX-2.3"}`, "not a CycloneDX"},
		{"noworkload.json", `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"tools":{"components":[{"type":"application","name":"k8s-aibom"}]}}}`, "no metadata.component"},
		{"badref.json", `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"tools":{"components":[{"type":"application","name":"k8s-aibom"}]},"component":{"type":"application","name":"x","bom-ref":"workload:a/b"}}}`, "is not workload:"},
		{"noprefix.json", `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"tools":{"components":[{"type":"application","name":"k8s-aibom"}]},"component":{"type":"application","name":"x","bom-ref":"a/Deployment/b"}}}`, "is not workload:"},
	} {
		p := write(c.name, c.body)
		if _, err := (&AIBOM{Paths: []string{p}}).Discover(context.Background()); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	big := filepath.Join(dir, "big.json")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxInputFile + 1); err != nil { // sparse: no disk used
		t.Fatal(err)
	}
	_ = f.Close()
	if _, err := (&AIBOM{Paths: []string{big}}).Discover(context.Background()); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("oversized: %v", err)
	}
	good, _ := filepath.Abs("testdata/aibom/cisco-aibom.cdx.json")
	link := filepath.Join(t.TempDir(), "link.json")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if _, err := (&AIBOM{Paths: []string{link}}).Discover(context.Background()); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("symlink: %v", err)
	}
	as, err := (&AIBOM{Paths: []string{dir, "testdata/aibom/cisco-aibom.cdx.json"}}).Discover(context.Background())
	if err == nil || len(as) != 6 {
		t.Errorf("partial: %d assets, %v", len(as), err)
	}
}

// B272 (T257): values from a BOM are cut and cleaned of control and format
// characters before they name an asset.
func TestAIBOMCleansValues(t *testing.T) {
	long := strings.Repeat("a", 2*maxInputString)
	p := filepath.Join(t.TempDir(), "bom.json")
	body := `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"tools":{"components":[{"type":"application","name":"cisco-aibom"}]}},
	"components":[{"bom-ref":"x","type":"machine-learning-model","name":"gpt\u001b[2J\u202e` + long + `","properties":[{"name":"cisco-aibom:file","value":"a\u0000.py"}]}]}`
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	as, err := (&AIBOM{Paths: []string{p}}).Discover(context.Background())
	if err != nil || len(as) != 1 {
		t.Fatal(err, as)
	}
	checkClean(t, as[0])
}

func checkClean(t *testing.T, a domain.Asset) {
	t.Helper()
	for _, v := range append([]string{a.Name}, values(a.Properties)...) {
		if len(v) > maxInputString || !utf8.ValidString(v) || strings.ContainsAny(v, "\x1b\u202e\x00") {
			t.Errorf("value not cleaned: %q", v)
		}
	}
}

func FuzzAIBOM(f *testing.F) {
	for _, name := range []string{"cisco-aibom.cdx.json", "k8s-aibom-chat.cdx.json"} {
		b, err := os.ReadFile(filepath.Join("testdata", "aibom", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.4","metadata":{"tools":[{"name":"k8s-aibom"}],"component":{"bom-ref":"workload:a/B/c","name":"c","type":"application"}},"components":[{"type":"machine-learning-model","name":"m"}]}`))
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<16 {
			return
		}
		p := filepath.Join(dir, "bom.json")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		as, _ := (&AIBOM{Paths: []string{p}}).Discover(context.Background())
		for _, a := range as {
			if a.Name == "" || a.Location == "" || a.Kind == "" {
				t.Fatalf("incomplete asset %+v", a)
			}
			checkClean(t, a)
		}
	})
}
