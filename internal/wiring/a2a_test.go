package wiring

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/adapters/inbound/httpapi"
	"github.com/ayege/cigua/adapters/outbound/sys"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
)

const a2aPolicy = `apiVersion: cigua.dev/v1beta1
kind: AgentPolicy
metadata: {name: agents}
spec:
  agents: ["spiffe://acme/*"]
  allow: [{server: "*", tool: "*"}]
  allowedPeers: ["spiffe://acme/peer"]
`

// TestA2ABindingEndToEnd: with the real catalog and Rego bundle, a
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

// TestA2ADelegatesEndToEnd (ADR-0048 amendment 3): an AgentPolicy's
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

// TestA2ADelegateLimitsEndToEnd (ADR-0048 amendment 5) with policies loaded
// from their YAML, the guard's session keys and the Scan API: a delegate needs
// a signed claim whose actor chain names the owner, and may use a context for
// delegateTTL after the owner first named it. The shipped a2a-delegated view
// finds each use that passed.
func TestA2ADelegateLimitsEndToEnd(t *testing.T) {
	const sup, worker = "spiffe://acme/supervisor", "spiffe://acme/workers/w1"
	dir, keys := t.TempDir(), t.TempDir()
	write := func(name, doc string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	policy := func(name, agents, more string) string {
		return `apiVersion: cigua.dev/v1beta1
kind: AgentPolicy
metadata: {name: ` + name + `}
spec:
  agents: ["` + agents + `"]
  allow: [{server: "*", tool: "*"}]
  allowedPeers: ["spiffe://acme/peer"]
  sessionKeys: [k1]
` + more
	}
	write(filepath.Join(dir, "supervisors.yaml"), policy("supervisors", sup, `  a2a: {delegates: ["spiffe://acme/workers/*"], delegateTTL: 2h, requireActorClaim: true}`+"\n"))
	write(filepath.Join(dir, "workers.yaml"), policy("workers", "spiffe://acme/workers/*", ""))
	write(filepath.Join(keys, "k1"), testSessionKey)
	empty := filepath.Join(dir, "plugins.none")
	write(empty, "plugins: []\n")
	g, err := BuildGuard(context.Background(), GuardOptions{ConfigDir: dir, PluginsFile: empty, NoBuiltinDetectors: true, SessionKeysDir: keys, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	start := time.Now()
	clock := func(after time.Duration) { g.Engine.A2A.Clock = fakes.Clock{T: start.Add(after)} }
	srv := httptest.NewServer((&httpapi.API{Engine: g.Engine, IDs: sys.IDGen{}, Principals: httpapi.ParsePrincipals("app=apptok,w1=workertok@"+worker, "")}).Handler())
	defer srv.Close()
	exp := start.Add(5 * time.Minute).Unix()
	post := func(token, agent string, act map[string]any) (int, map[string]any) {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"path": "/a2a", "agent": agent, "peer": "spiffe://acme/peer",
			"body": `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","contextId":"ctx-1","parts":[{"text":"status?"}]}}}`})
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/scan/message", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+token)
		claim := map[string]any{"sub": agent, "sid": "s-" + agent, "exp": exp}
		if act != nil {
			claim["act"] = act
		}
		req.Header.Set("X-Cigua-Session-Claim", signClaimWith(t, claim))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, out
	}
	owner := map[string]any{"sub": sup, "sid": "s-" + sup}
	clock(0)
	for _, c := range []struct {
		name, agent string
		after       time.Duration
		act         map[string]any
		want, says  string
	}{
		{"the owner", sup, 0, nil, "allow", ""},
		{"a delegate without an actor", worker, time.Minute, nil, "block", "a2a.requireActorClaim"},
		{"a delegate another worker started", worker, time.Minute, map[string]any{"sub": "spiffe://acme/workers/w2", "sid": "x"}, "block", "a2a.requireActorClaim"},
		{"a delegate the owner started", worker, time.Minute, owner, "allow", ""},
		{"the owner again", sup, 119 * time.Minute, nil, "allow", ""},
		{"the delegate at the end of its time", worker, 2 * time.Hour, owner, "block", "a2a.delegateTTL"},
		{"the owner after it", sup, 3 * time.Hour, nil, "allow", ""},
	} {
		clock(c.after)
		code, out := post("apptok", c.agent, c.act)
		if reasons := fmt.Sprint(out["reasons"]); code != http.StatusOK || out["action"] != c.want || !strings.Contains(reasons, c.says) || strings.Contains(reasons, sup) {
			t.Errorf("%s: %d %v %s, want %s %s, and no owner named", c.name, code, out["action"], reasons, c.want, c.says)
		}
	}
	// As on /v1/toolcall, a key bound to the worker may not name the
	// supervisor's session as its parent.
	if code, out := post("workertok", worker, owner); code != http.StatusForbidden {
		t.Errorf("a key bound to another agent than the parent: %d %v", code, out)
	}
	v, _ := catalog.View("a2a-delegated")
	q, err := app.DecisionFields().Parse(v.Query, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if page, err := g.Store.Decisions.Query(context.Background(), q); err != nil || len(page.Items) != 1 || page.Items[0].Agent != worker || page.Items[0].A2ADelegatedBy != "supervisors" {
		t.Fatalf("the a2a-delegated view: %d decisions, %v; want the one use that passed", len(page.Items), err)
	}
}
