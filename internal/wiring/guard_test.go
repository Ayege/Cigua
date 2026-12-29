package wiring

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/adapters/outbound/flowstore"
	"github.com/ayege/cigua/adapters/outbound/sessionstore"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
)

func TestGlobMatch(t *testing.T) {
	for _, c := range []struct {
		p, s string
		want bool
	}{
		{"spiffe://acme.dev/ns/support/*", "spiffe://acme.dev/ns/support/sa/bot", true},
		{"spiffe://acme.dev/ns/support/*", "spiffe://acme.dev/ns/billing/sa/bot", false},
		{"*", "anything", true},
		{"spiffe://a.b/x", "spiffe://a.b/x", true},
		{"spiffe://a.b/x", "spiffe://aXb/x", false},
	} {
		if got := domain.GlobMatch(c.p, c.s); got != c.want {
			t.Errorf("domain.GlobMatch(%q, %q) = %v", c.p, c.s, got)
		}
	}
}

func TestReloadSwapsConfigWithoutRace(t *testing.T) {
	dir := t.TempDir()
	write := func(action string) {
		y := "apiVersion: cigua.dev/v1beta1\nkind: SecurityProfile\nmetadata:\n  name: default\nspec:\n  defaultAction: " + action + "\n"
		if err := os.WriteFile(filepath.Join(dir, "p.yaml"), []byte(y), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("block")
	empty := filepath.Join(t.TempDir(), "plugins.yaml")
	_ = os.WriteFile(empty, []byte("plugins: []\n"), 0o600)
	g, err := BuildGuard(context.Background(), GuardOptions{ConfigDir: dir, PluginsFile: empty})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if g.Engine.Route("").Profile.DefaultAction != domain.ActionBlock {
		t.Fatal("initial profile not loaded")
	}
	done := make(chan struct{})
	go func() { // concurrent readers
		for {
			select {
			case <-done:
				return
			default:
				_ = g.Engine.Route("x").Profile
				_, _ = g.Engine.AgentPolicy("a")
			}
		}
	}()
	time.Sleep(10 * time.Millisecond)
	write("flag")
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(filepath.Join(dir, "p.yaml"), future, future)
	changed, err := g.Reload()
	close(done)
	if err != nil || !changed {
		t.Fatalf("reload: changed=%v err=%v", changed, err)
	}
	if g.Engine.Route("").Profile.DefaultAction != domain.ActionFlag {
		t.Fatal("reloaded profile not active")
	}
	if changed, _ := g.Reload(); changed {
		t.Fatal("unchanged directory must not reload")
	}
	write("nonsense")
	_ = os.Chtimes(filepath.Join(dir, "p.yaml"), future.Add(time.Second), future.Add(time.Second))
	if _, err := g.Reload(); err == nil || g.Engine.Route("").Profile.DefaultAction != domain.ActionFlag {
		t.Fatal("invalid config must be rejected and the previous config kept")
	}
}

// At match: a request identity that is not a valid SPIFFE id takes no
// AgentPolicy, not even one for "*". "" and dot-segment, mixed-case
// or percent-encoded variants never match the glob.
func TestAgentPolicyMatchesOnlyValidSPIFFEIDs(t *testing.T) {
	dir := t.TempDir()
	y := "apiVersion: cigua.dev/v1beta1\nkind: AgentPolicy\nmetadata: {name: support}\nspec:\n  agents: [\"spiffe://acme.dev/ns/support/*\"]\n" +
		"---\napiVersion: cigua.dev/v1beta1\nkind: AgentPolicy\nmetadata: {name: everyone}\nspec:\n  agents: [\"*\"]\n  defaultAction: flag\n"
	if err := os.WriteFile(filepath.Join(dir, "ap.yaml"), []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(t.TempDir(), "plugins.yaml")
	_ = os.WriteFile(empty, []byte("plugins: []\n"), 0o600)
	g, err := BuildGuard(context.Background(), GuardOptions{ConfigDir: dir, PluginsFile: empty, NoBuiltinDetectors: true})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	for id, want := range map[string]string{
		"spiffe://acme.dev/ns/support/sa/bot": "support",
		"spiffe://acme.dev/ns/billing/sa/bot": "everyone",
		"":                                    "",
		"bot":                                 "",
		"spiffe://acme.dev/ns/support/../admin/sa/x": "",
		"spiffe://acme.dev/ns/support/sa/bot/":       "",
		"spiffe://ACME.dev/ns/support/sa/bot":        "",
		"spiffe://acme.dev/ns/support/%2e%2e/x":      "",
	} {
		p, ok := g.Engine.AgentPolicy(id)
		if got := map[bool]string{true: p.Name}[ok]; got != want {
			t.Errorf("AgentPolicy(%q) = %q, want %q", id, got, want)
		}
	}
}

// At match, A2A: a peer that is not a valid SPIFFE id is no allowed
// peer, even when allowedPeers' glob would match its text. Real Rego bundle.
func TestA2APeerMustBeAValidSPIFFEID(t *testing.T) {
	dir := t.TempDir()
	y := "apiVersion: cigua.dev/v1beta1\nkind: AgentPolicy\nmetadata: {name: support}\nspec:\n  agents: [\"spiffe://acme.dev/ns/support/*\"]\n" +
		"  allowedPeers: [\"spiffe://acme.dev/ns/billing/*\"]\n  allow: [{server: \"*\", tool: \"message/*\"}]\n"
	if err := os.WriteFile(filepath.Join(dir, "ap.yaml"), []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(t.TempDir(), "plugins.yaml")
	_ = os.WriteFile(empty, []byte("plugins: []\n"), 0o600)
	g, err := BuildGuard(context.Background(), GuardOptions{ConfigDir: dir, PluginsFile: empty, NoBuiltinDetectors: true})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	const agent = "spiffe://acme.dev/ns/support/sa/bot"
	pol, ok := g.Engine.AgentPolicy(agent)
	if !ok {
		t.Fatal("no policy for the agent")
	}
	for peer, want := range map[string]domain.Action{
		"spiffe://acme.dev/ns/billing/sa/ledger":           domain.ActionAllow,
		"spiffe://acme.dev/ns/billing/../admin/sa/root":    domain.ActionBlock,
		"spiffe://acme.dev/ns/billing/%2e%2e/admin/sa/x":   domain.ActionBlock,
		"spiffe://acme.dev/ns/billing/sa/ledger/":          domain.ActionBlock,
		"spiffe://acme.dev/ns/billing/sa/ledger?admin=yes": domain.ActionBlock,
	} {
		v, err := g.ToolCalls.Decide(context.Background(), g.Engine.Route("").Profile, pol, domain.ToolCall{RequestID: "r", Agent: agent,
			Server: peer, Tool: "message/send", Protocol: domain.ProtocolA2A, ArgsInspected: true})
		if err != nil || v.Action != want {
			t.Errorf("peer %q: %s %v (err %v), want %s", peer, v.Action, v.Reasons, err, want)
		}
	}
}

// T129 end to end with the real policy bundle: when a detector cannot be
// reached, a small prompt follows the failure mode (open: flagged), but
// content larger than one inspection window is blocked. Size never buys a
// fail-open.
func TestOversizedContentFailsClosedWhenADetectorFails(t *testing.T) {
	dir := t.TempDir()
	plugins := filepath.Join(dir, "plugins.yaml")
	_ = os.WriteFile(plugins, []byte("plugins:\n  - {name: down, kind: Detector, endpoint: \"127.0.0.1:1\"}\n"), 0o600)
	g, err := BuildGuard(context.Background(), GuardOptions{PluginsFile: plugins, NoBuiltinDetectors: true})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	prof := g.Engine.Route("").Profile
	small, err := g.Inspect.Inspect(context.Background(), prof, domain.Content{Direction: domain.DirectionPrompt, Body: []byte("hello")})
	if err != nil || small.Action != domain.ActionFlag || len(small.FailedDetectors) != 1 {
		t.Fatalf("small prompt with a failed detector: action %v failed %v err %v", small.Action, small.FailedDetectors, err)
	}
	big, err := g.Inspect.Inspect(context.Background(), prof, domain.Content{Direction: domain.DirectionPrompt, Body: bytes.Repeat([]byte("lorem ipsum "), 20000)})
	if err != nil || big.Action != domain.ActionBlock {
		t.Fatalf("oversized prompt with a failed detector must block: action %v reasons %v err %v", big.Action, big.Reasons, err)
	}
}

// Close waits for queued quarantine releases, but not past the limit.
func TestWaitAtMostReturnsWhenTheWaitEndsOrTheLimitPasses(t *testing.T) {
	if !waitAtMost(func() {}, time.Second) {
		t.Fatal("a wait that ends at once reported the limit")
	}
	block := make(chan struct{})
	defer close(block)
	start := time.Now()
	if waitAtMost(func() { <-block }, 20*time.Millisecond) {
		t.Fatal("a wait that never ends reported done")
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("waitAtMost held for %v past a 20ms limit", d)
	}
}

// The GatewayPolicy key requireAtJwt reaches the guard's MCP OAuth
// policy, and it stays off when the key is absent (RFC 9068 typ check).
func TestMCPAuthRequireAtJWTIsWired(t *testing.T) {
	for _, c := range []struct {
		name, key string
		want      bool
	}{
		{"absent", "", false},
		{"on", "    requireAtJwt: true\n", true},
	} {
		// The P-256 base point (SEC 2 v2, 2010, §2.4.2): a valid public key.
		jwks := `{"keys":[{"kty":"EC","crv":"P-256","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"}]}`
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			y := "apiVersion: cigua.dev/v1beta1\nkind: GatewayPolicy\nmetadata:\n  name: mcp\nspec:\n  targetRef: mcp\n  mcpAuth:\n" +
				"    resource: https://mcp.acme.example\n    issuers:\n      - issuer: https://auth.acme.example\n        jwks: '" + jwks + "'\n" + c.key
			if err := os.WriteFile(filepath.Join(dir, "gp.yaml"), []byte(y), 0o600); err != nil {
				t.Fatal(err)
			}
			sn, err := loadSnapshot(GuardOptions{ConfigDir: dir})
			if err != nil {
				t.Fatal(err)
			}
			pol := sn.mcpAuth["mcp"]
			if pol == nil || pol.RequireATJWT != c.want {
				t.Fatalf("policy %+v, want RequireATJWT %v", pol, c.want)
			}
		})
	}
}

// ADR-0043: the guard keys an Envoy Gateway route by "<ns>/<name>" of its
// HTTPRoute (xds.route_name). A GatewayPolicy's targetRef names an
// HTTPRoute in the policy's own namespace (Gateway API policy attachment),
// so it is keyed by "<ns>/<targetRef>" as well as by the bare name a
// standalone Envoy route carries. A namespaced targetRef is kept as it is,
// and a policy in another namespace does not reach the route.
func TestGatewayPolicyRouteKeys(t *testing.T) {
	dir := t.TempDir()
	y := "apiVersion: cigua.dev/v1beta1\nkind: SecurityProfile\nmetadata:\n  name: strict\nspec: {}\n---\n" +
		"apiVersion: cigua.dev/v1beta1\nkind: GatewayPolicy\nmetadata:\n  name: chat\n  namespace: cigua-system\nspec:\n  targetRef: chat\n  profile: strict\n  tokensPerMinute: 10\n  credentialAudience: api.example\n---\n" +
		"apiVersion: cigua.dev/v1beta1\nkind: GatewayPolicy\nmetadata:\n  name: other\nspec:\n  targetRef: apps/mcp\n  profile: strict\n  protocols: [mcp]\n"
	if err := os.WriteFile(filepath.Join(dir, "gp.yaml"), []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	sn, err := loadSnapshot(GuardOptions{ConfigDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"chat", "cigua-system/chat", "apps/mcp"} {
		if _, ok := sn.routeProfile[key]; !ok {
			t.Errorf("no profile for route %q", key)
		}
	}
	if _, ok := sn.routeProfile["tenant-a/chat"]; ok {
		t.Error("a route in another namespace took the policy")
	}
	if sn.budget["cigua-system/chat"] != 10 || sn.credAud["cigua-system/chat"] != "api.example" {
		t.Errorf("budget %v credential audiences %v", sn.budget, sn.credAud)
	}
	// The guard reads a route's JSON-RPC protocols.
	if got := sn.protocols["apps/mcp"]; len(got) != 1 || got[0] != domain.ProtocolMCP || sn.protocols["chat"] != nil {
		t.Errorf("protocols %v", sn.protocols)
	}
}

// ADR-0041: shared flow stores replace the memory stores, and the core then
// hashes without a key of its own (the stores key with the deployment's).
// Session features go to the shared store too.
func TestSharedFlowStores(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "plugins.yaml")
	_ = os.WriteFile(empty, []byte("plugins: []\n"), 0o600)
	prov, plans, a2a, sessions, items := &fakes.Provenance{}, &flowstore.Plans{}, &flowstore.A2ABindings{}, &fakes.Sessions{}, &flowstore.ReasoningItems{}
	g, err := BuildGuard(context.Background(), GuardOptions{PluginsFile: empty, NoBuiltinDetectors: true,
		FlowStores: &FlowStores{Provenance: prov, Plans: plans, A2A: a2a, Sessions: sessions, Reasoning: items}})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	f := g.Inspect.Flow
	if f.Store != prov || g.ToolCalls.Plans.Store != plans || f.Key != nil || f.TTL != FlowTTL {
		t.Fatalf("shared stores not wired: %+v", f)
	}
	if g.Engine.A2A.Store != a2a {
		t.Fatal("the shared A2A binding store is not wired (B227)")
	}
	if r := g.Engine.Reasoning; r.Store != items || r.Key != nil {
		t.Fatalf("the shared reasoning store is not wired, or the core keeps a key of its own (B227): %T %d", r.Store, len(r.Key))
	}
	if g.Inspect.Sessions.Store != sessions {
		t.Fatalf("shared session store not wired: %T", g.Inspect.Sessions.Store)
	}
	// A shared store without A2A bindings or reasoning items keeps them in
	// memory.
	noA2A, err := BuildGuard(context.Background(), GuardOptions{PluginsFile: empty, NoBuiltinDetectors: true,
		FlowStores: &FlowStores{Provenance: prov, Plans: plans}})
	if err != nil {
		t.Fatal(err)
	}
	defer noA2A.Close()
	if st, ok := noA2A.Engine.A2A.Store.(*flowstore.A2ABindings); !ok || st == a2a {
		t.Fatal("without a shared A2A store the bindings stay in memory")
	}
	if r := noA2A.Engine.Reasoning; r.Store == items || len(r.Key) != 32 {
		t.Fatal("without a shared reasoning store the items stay in memory under a per-process key")
	}
	mem, err := BuildGuard(context.Background(), GuardOptions{PluginsFile: empty, NoBuiltinDetectors: true})
	if err != nil {
		t.Fatal(err)
	}
	defer mem.Close()
	if _, ok := mem.Inspect.Flow.Store.(*flowstore.Provenance); !ok || len(mem.Inspect.Flow.Key) != 32 {
		t.Fatal("the memory store keeps a per-process key")
	}
	if _, ok := mem.Inspect.Sessions.Store.(*sessionstore.Memory); !ok {
		t.Fatalf("session store %T, want the memory store", mem.Inspect.Sessions.Store)
	}
}

// The plan registry's bounds and TTL come from the options, not only
// the defaults: one agent past its own bound is refused, and the plan lives
// for the TTL given.
func TestPlanLimitsAreOptions(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "plugins.yaml")
	_ = os.WriteFile(empty, []byte("plugins: []\n"), 0o600)
	g, err := BuildGuard(context.Background(), GuardOptions{PluginsFile: empty, NoBuiltinDetectors: true,
		PlanTTL: time.Hour, PlanMax: 5, PlanMaxPerAgent: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	plans := g.ToolCalls.Plans
	p, err := plans.Submit(context.Background(), domain.Plan{Agent: "spiffe://a/b", Session: "s1", Tools: []string{"crm/*"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := p.ExpiresAt.Sub(p.Submitted); got != time.Hour {
		t.Fatalf("plan lives %s, want the option's 1h", got)
	}
	if _, err := plans.Submit(context.Background(), domain.Plan{Agent: "spiffe://a/b", Session: "s2", Tools: []string{"crm/*"}}, ""); !errors.Is(err, app.ErrPlanLimit) {
		t.Fatalf("a second live plan past PlanMaxPerAgent=1: %v, want ErrPlanLimit", err)
	}
}

// TestPolicyGrants: the AgentPolicy grants in effect, with the
// session each names, for the shared state's counter collector.
func TestPolicyGrants(t *testing.T) {
	dir := t.TempDir()
	y := "apiVersion: cigua.dev/v1beta1\nkind: AgentPolicy\nmetadata: {name: support}\nspec:\n  agents: [\"spiffe://acme.dev/ns/support/*\"]\n" +
		"  grants:\n  - {name: refund, tools: [{server: billing, tool: refund}], maxCalls: 3}\n" +
		"  - {name: task, tools: [{server: billing, tool: lookup}], session: t7}\n"
	if err := os.WriteFile(filepath.Join(dir, "ap.yaml"), []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := BuildGuard(context.Background(), GuardOptions{ConfigDir: dir, PluginsFile: emptyPlugins(t), NoBuiltinDetectors: true})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if got, want := g.PolicyGrants(), map[string]string{"support/refund": "", "support/task": "t7"}; !maps.Equal(got, want) {
		t.Fatalf("policy grants %v, want %v", got, want)
	}
}

// An install with no sink and no store still says what it refused, and the
// request limit of a GatewayPolicy is enforced and reloaded.
func TestDecisionLinesAndRequestLimitAreWired(t *testing.T) {
	dir := t.TempDir()
	write := func(limit string) {
		y := "apiVersion: cigua.dev/v1beta1\nkind: SecurityProfile\nmetadata:\n  name: default\nspec:\n  defaultAction: block\n---\n" +
			"apiVersion: cigua.dev/v1beta1\nkind: GatewayPolicy\nmetadata:\n  name: chat\nspec:\n  targetRef: chat\n  profile: default\n  requestsPerMinute: " + limit + "\n"
		if err := os.WriteFile(filepath.Join(dir, "p.yaml"), []byte(y), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("1")
	empty := filepath.Join(t.TempDir(), "plugins.yaml")
	if err := os.WriteFile(empty, []byte("plugins: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var lines bytes.Buffer
	g, err := BuildGuard(context.Background(), GuardOptions{ConfigDir: dir, PluginsFile: empty, DecisionLines: &lines})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	send := func(id string) int {
		return g.Engine.Request(context.Background(), guard.Meta{RequestID: id, Path: "/v1/chat/completions", Route: "chat"},
			[]byte(`{"model":"m","messages":[{"role":"user","content":"private words"}]}`)).Status
	}
	send("one")
	if got := send("two"); got != 429 {
		t.Fatalf("second request: status %d, want 429", got)
	}
	if s := lines.String(); !strings.Contains(s, `"request_id":"two"`) || !strings.Contains(s, "request limit exceeded") || strings.Contains(s, "private words") {
		t.Fatalf("decision lines: %s", s)
	}
	write("5")
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(filepath.Join(dir, "p.yaml"), future, future)
	if changed, err := g.Reload(); err != nil || !changed {
		t.Fatalf("reload: %v %v", changed, err)
	}
	if got := send("three"); got == 429 {
		t.Fatal("a raised limit must apply on reload")
	}
}
