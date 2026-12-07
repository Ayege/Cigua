package wiring

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/ayege/cigua/adapters/inbound/guard"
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
