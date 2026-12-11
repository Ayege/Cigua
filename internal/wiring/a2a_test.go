package wiring

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

const a2aPolicy = `apiVersion: cigua.dev/v1beta1
kind: AgentPolicy
metadata: {name: agents}
spec:
  agents: ["spiffe://acme/*"]
  allow: [{server: "*", tool: "*"}]
  allowedPeers: ["spiffe://acme/peer"]
`

// TestA2ABindingEndToEnd (B209): with the real catalog and Rego bundle, a
// context alice opened is refused to bob with a CG-AG-005 finding; with
// -a2a-bind=false it is not.
func TestA2ABindingEndToEnd(t *testing.T) {
	build := func(off bool) *Guard {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "p.yaml"), []byte(a2aPolicy), 0o600); err != nil {
			t.Fatal(err)
		}
		empty := filepath.Join(dir, "plugins.none")
		_ = os.WriteFile(empty, []byte("plugins: []\n"), 0o600)
		g, err := BuildGuard(context.Background(), GuardOptions{ConfigDir: dir, PluginsFile: empty, NoBuiltinDetectors: true, NoA2ABinding: off})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(g.Close)
		return g
	}
	send := func(g *Guard, agent string) guard.Outcome {
		return g.Engine.Request(context.Background(), guard.Meta{Path: "/", Agent: agent, Peer: "spiffe://acme/peer"},
			[]byte(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","contextId":"ctx-1","parts":[{"text":"status?"}]}}}`))
	}
	g := build(false)
	if out := send(g, "spiffe://acme/alice"); out.Action != domain.ActionAllow {
		t.Fatalf("alice: %v %v", out.Action, out.Reasons)
	}
	out := send(g, "spiffe://acme/bob")
	if out.Action != domain.ActionBlock {
		t.Fatalf("bob: %v %v", out.Action, out.Reasons)
	}
	found := false
	for _, v := range out.Verdicts {
		for _, f := range v.Findings {
			found = found || f.DetectionID == guard.IDA2ABinding && f.Severity == domain.SeverityHigh
		}
	}
	if !found {
		t.Fatalf("want a high %s finding: %+v", guard.IDA2ABinding, out.Verdicts)
	}
	off := build(true)
	_ = send(off, "spiffe://acme/alice")
	if out := send(off, "spiffe://acme/bob"); out.Action != domain.ActionAllow {
		t.Fatalf("binding off: %v %v", out.Action, out.Reasons)
	}
}

// TestA2ADelegatesEndToEnd (B227, ADR-0048 amendment 3): an AgentPolicy's
// a2a.delegates, loaded from its YAML, let the listed identities use the
// contexts its agents own; the use is a searchable a2a_delegated decision,
// and an identity it does not list is still refused.
func TestA2ADelegatesEndToEnd(t *testing.T) {
	dir := t.TempDir()
	for name, doc := range map[string]string{
		"supervisors.yaml": `apiVersion: cigua.dev/v1beta1
kind: AgentPolicy
metadata: {name: supervisors}
spec:
  agents: ["spiffe://acme/supervisor"]
  allow: [{server: "*", tool: "*"}]
  allowedPeers: ["spiffe://acme/peer"]
  a2a: {delegates: ["spiffe://acme/workers/*"]}
`,
		"workers.yaml": `apiVersion: cigua.dev/v1beta1
kind: AgentPolicy
metadata: {name: workers}
spec:
  agents: ["spiffe://acme/workers/*", "spiffe://acme/mallory"]
  allow: [{server: "*", tool: "*"}]
  allowedPeers: ["spiffe://acme/peer"]
`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	empty := filepath.Join(dir, "plugins.none")
	_ = os.WriteFile(empty, []byte("plugins: []\n"), 0o600)
	g, err := BuildGuard(context.Background(), GuardOptions{ConfigDir: dir, PluginsFile: empty, NoBuiltinDetectors: true, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	ctx := context.Background()
	send := func(agent string) guard.Outcome {
		return g.Engine.Request(ctx, guard.Meta{Path: "/", Agent: agent, Session: "s", Peer: "spiffe://acme/peer"},
			[]byte(`{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","contextId":"ctx-1","parts":[{"text":"status?"}]}}}`))
	}
	for _, c := range []struct {
		agent string
		want  domain.Action
	}{
		{"spiffe://acme/supervisor", domain.ActionAllow},
		{"spiffe://acme/workers/w1", domain.ActionAllow},
		{"spiffe://acme/mallory", domain.ActionBlock},
	} {
		if out := send(c.agent); out.Action != c.want {
			t.Fatalf("%s: %v %v, want %v", c.agent, out.Action, out.Reasons, c.want)
		}
	}
	q, err := app.DecisionFields().Parse("kind:a2a_delegated a2a_delegated_by:supervisors agent:spiffe://acme/workers/w1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if page, err := g.Store.Decisions.Query(ctx, q); err != nil || len(page.Items) != 1 {
		t.Fatalf("want one a2a_delegated decision, got %d (%v)", len(page.Items), err)
	}
}
