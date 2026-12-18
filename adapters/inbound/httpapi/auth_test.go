package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/adapters/outbound/store"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
)

func TestParsePrincipals(t *testing.T) {
	ps := ParsePrincipals(" tok1, app=tok2 ,bot=tok3@spiffe://acme.dev/ns/support/*,", "alice=atok")
	want := []Principal{
		{Name: "key-1", Token: "tok1"},
		{Name: "app", Token: "tok2"},
		{Name: "bot", Token: "tok3", Agents: "spiffe://acme.dev/ns/support/*"},
		{Name: "alice", Token: "atok", Approver: true},
	}
	if len(ps) != len(want) {
		t.Fatalf("got %+v", ps)
	}
	for i := range want {
		if ps[i] != want[i] {
			t.Errorf("principal %d = %+v, want %+v", i, ps[i], want[i])
		}
	}
	if len(ParsePrincipals("", " , ")) != 0 {
		t.Error("empty lists must yield no principals")
	}
}

func TestIsLoopback(t *testing.T) {
	for addr, want := range map[string]bool{"127.0.0.1:8080": true, "localhost:1": true, "[::1]:8080": true, ":8080": false, "0.0.0.0:8080": false, "10.0.0.5:80": false, "bad": false} {
		if IsLoopback(addr) != want {
			t.Errorf("IsLoopback(%q) != %v", addr, want)
		}
	}
}

func TestGlobMatch(t *testing.T) {
	for _, c := range []struct {
		p, s string
		want bool
	}{{"spiffe://a/*", "spiffe://a/x/y", true}, {"spiffe://a/*", "spiffe://b/x", false}, {"a*c*e", "abcde", true}, {"a*c*e", "abde", false}, {"exact", "exact", true}, {"exact", "exact2", false}, {"*", "", true}} {
		if domain.GlobMatch(c.p, c.s) != c.want {
			t.Errorf("domain.GlobMatch(%q, %q) != %v", c.p, c.s, c.want)
		}
	}
}

// approvalAPI serves an engine whose policy requires approval for "refund".
func approvalAPI(t *testing.T, a *API) (*httptest.Server, *app.ApproveToolCalls) {
	t.Helper()
	cat, _ := domain.NewCatalog(nil)
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{
		app.RuleRuntimeDecision: func(map[string]any) domain.Decision { return domain.Decision{Action: domain.ActionAllow} },
		app.RuleToolCall: func(in map[string]any) domain.Decision {
			if in["call"].(map[string]any)["tool"] == "refund" {
				return domain.Decision{Action: domain.ActionRequireApproval, Reasons: []string{"needs approval"}}
			}
			return domain.Decision{Action: domain.ActionAllow}
		}}}
	insp := &app.InspectContent{Detectors: &fakes.Detectors{}, Policy: pol, Catalog: cat, Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{}}
	appr := &app.ApproveToolCalls{Store: &store.MemoryApprovals{}, Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{}}
	// The tests name sessions in the body: sessionSource client (ADR-0044).
	a.Engine = &guard.Engine{Inspect: insp, ToolCalls: &app.DecideToolCall{Policy: pol, Inspect: insp, Approvals: appr}, Approvals: appr,
		AgentPolicy: func(string) (domain.AgentPolicy, bool) {
			return domain.AgentPolicy{Name: "p", SessionSource: domain.SessionSourceClient}, true
		}}
	a.IDs = &fakes.IDGen{}
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(srv.Close)
	return srv, appr
}

func do(t *testing.T, srv *httptest.Server, method, path, token, body string, hdr ...string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestLockedAPIRefusesCallsButAnswersHealth(t *testing.T) {
	srv, _ := approvalAPI(t, &API{Locked: true})
	if code, _ := do(t, srv, "POST", "/v1/scan", "", `{"content":"x"}`); code != http.StatusUnauthorized {
		t.Fatalf("locked API answered %d", code)
	}
	if code, _ := do(t, srv, "GET", "/v1/approvals", "", ""); code != http.StatusUnauthorized {
		t.Fatalf("locked API listed approvals: %d", code)
	}
	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("healthz must answer without a key: %v", err)
	}
}

// TestReadyzDetails (ADR-0045): /readyz answers 200 without a key, with the
// details the guard supplies; status is always "ready" and cannot be
// overridden by a detail.
func TestReadyzDetails(t *testing.T) {
	srv, _ := approvalAPI(t, &API{Locked: true, Ready: func() map[string]any {
		return map[string]any{"status": "broken", "policy": map[string]any{"last_rejected": map[string]any{"reason": "contents"}}}
	}})
	code, out := do(t, srv, "GET", "/readyz", "", "")
	pol, _ := out["policy"].(map[string]any)
	rej, _ := pol["last_rejected"].(map[string]any)
	if code != http.StatusOK || out["status"] != "ready" || rej["reason"] != "contents" {
		t.Fatalf("readyz: %d %v", code, out)
	}
}

// B554: from SIGTERM (Draining closed) /readyz answers 503 "draining",
// with its details, so a load balancer that probes it rather than following
// the endpoints stops sending calls during the drain delay.
func TestReadyzAnswers503WhileDraining(t *testing.T) {
	draining := make(chan struct{})
	srv, _ := approvalAPI(t, &API{Draining: draining, Ready: func() map[string]any { return map[string]any{"policy": map[string]any{}} }})
	if code, out := do(t, srv, "GET", "/readyz", "", ""); code != http.StatusOK || out["status"] != "ready" {
		t.Fatalf("before the drain: %d %v", code, out)
	}
	close(draining)
	if code, out := do(t, srv, "GET", "/readyz", "", ""); code != http.StatusServiceUnavailable || out["status"] != "draining" || out["policy"] == nil {
		t.Fatalf("draining: %d %v", code, out)
	}
}

func TestAPIKeyRequired(t *testing.T) {
	srv, _ := approvalAPI(t, &API{APIKeys: []string{"legacy"}})
	if code, _ := do(t, srv, "POST", "/v1/scan", "", `{"content":"x"}`); code != http.StatusUnauthorized {
		t.Fatalf("missing key: %d", code)
	}
	if code, _ := do(t, srv, "POST", "/v1/scan", "wrong", `{"content":"x"}`); code != http.StatusUnauthorized {
		t.Fatalf("wrong key: %d", code)
	}
	if code, _ := do(t, srv, "POST", "/v1/scan", "legacy", `{"content":"x"}`); code != http.StatusOK {
		t.Fatalf("valid key: %d", code)
	}
}

// T15: the caller that asked for the action cannot approve it, and the
// approver's name comes from its key, not from a header.
func TestOnlyApproverKeysDecideApprovals(t *testing.T) {
	srv, appr := approvalAPI(t, &API{Principals: ParsePrincipals("bot=apptok@spiffe://acme/*", "alice=atok")})
	refund := `{"path":"/mcp","agent":"spiffe://acme/bot","body":"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"refund\",\"arguments\":{\"amount\":5}}}"}`
	code, out := do(t, srv, "POST", "/v1/scan/message", "apptok", refund)
	if code != 200 || out["action"] != "require_approval" {
		t.Fatalf("refund: %d %v", code, out)
	}
	pending, _ := appr.Store.List(context.Background(), domain.ApprovalPending)
	if len(pending) != 1 {
		t.Fatalf("want one pending approval, got %d", len(pending))
	}
	path := "/v1/approvals/" + pending[0].ID + "/approve"
	if code, _ := do(t, srv, "POST", path, "apptok", `{}`, "X-Cigua-Approver", "ceo"); code != http.StatusForbidden {
		t.Fatalf("an application key approved its own agent's action: %d", code)
	}
	code, out = do(t, srv, "POST", path, "atok", `{}`, "X-Cigua-Approver", "ceo")
	if code != 200 || out["approver"] != "alice" {
		t.Fatalf("approver key: %d %v (the header must not name the approver)", code, out)
	}
	if code, out := do(t, srv, "POST", "/v1/scan/message", "apptok", refund); code != 200 || out["action"] != "allow" {
		t.Fatalf("approved call must pass once: %d %v", code, out)
	}
	if _, out := do(t, srv, "POST", "/v1/scan/message", "apptok", refund); out["action"] != "require_approval" {
		t.Fatalf("an approval is single use, got %v", out["action"])
	}
}

// Security-critical code §3: the principal kinds have disjoint rights. An
// approver key decides approvals; it cannot scan or make a tool call as an
// agent, bound or not (B163).
func TestApproverKeysCannotActAsAgents(t *testing.T) {
	srv, _ := approvalAPI(t, &API{Principals: ParsePrincipals("bot=apptok@spiffe://acme/*", "alice=atok,team=ttok@spiffe://acme/*")})
	call := `{"agent":"spiffe://acme/bot","server":"s","tool":"lookup","arguments":{}}`
	for _, tok := range []string{"atok", "ttok"} {
		if code, _ := do(t, srv, "POST", "/v1/toolcall", tok, call); code != http.StatusForbidden {
			t.Errorf("approver key %s made a tool call: %d", tok, code)
		}
		if code, _ := do(t, srv, "POST", "/v1/scan", tok, `{"content":"x","attributes":{"spiffe_id":"spiffe://acme/bot"}}`); code != http.StatusForbidden {
			t.Errorf("approver key %s scanned as an agent: %d", tok, code)
		}
		if code, _ := do(t, srv, "POST", "/v1/scan/message", tok, `{"path":"/x","agent":"spiffe://acme/bot","body":"hi"}`); code != http.StatusForbidden {
			t.Errorf("approver key %s sent a message as an agent: %d", tok, code)
		}
		if code, _ := do(t, srv, "GET", "/v1/approvals", tok, ""); code != http.StatusOK {
			t.Errorf("approver key %s must still list approvals: %d", tok, code)
		}
	}
	if code, _ := do(t, srv, "POST", "/v1/toolcall", "apptok", call); code != http.StatusOK {
		t.Fatalf("the application key keeps its rights: %d", code)
	}
}

// A token in two lists would resolve by list order, so an agent's key could
// also be an approver key (B164, and with it self-approval, B161).
func TestCheckPrincipalsRefusesSharedTokens(t *testing.T) {
	if err := CheckPrincipals(ParsePrincipals("bot=same@spiffe://acme/*", "alice=atok")); err != nil {
		t.Fatalf("distinct tokens: %v", err)
	}
	if err := CheckPrincipals(ParsePrincipals("bot=same@spiffe://acme/*", "alice=same")); err == nil {
		t.Fatal("a token that is both an application and an approver key must be refused")
	}
	if err := CheckPrincipals(ParsePrincipals("a=t1,b=t1", "")); err == nil {
		t.Fatal("two application keys with one token must be refused")
	}
}

func TestKeyBoundToAgents(t *testing.T) {
	srv, _ := approvalAPI(t, &API{Principals: ParsePrincipals("bot=apptok@spiffe://acme/*,any=anytok", "")})
	call := func(agent string) string {
		return `{"agent":"` + agent + `","server":"s","tool":"lookup","arguments":{}}`
	}
	if code, _ := do(t, srv, "POST", "/v1/toolcall", "apptok", call("spiffe://acme/bot")); code != 200 {
		t.Fatalf("own agent: %d", code)
	}
	if code, _ := do(t, srv, "POST", "/v1/toolcall", "apptok", call("spiffe://other/admin")); code != http.StatusForbidden {
		t.Fatalf("a bound key acted for another agent: %d", code)
	}
	if code, _ := do(t, srv, "POST", "/v1/scan/message", "apptok", `{"path":"/x","agent":"spiffe://other/admin","body":"hi"}`); code != http.StatusForbidden {
		t.Fatalf("a bound key acted for another agent on /v1/scan/message: %d", code)
	}
	if code, _ := do(t, srv, "POST", "/v1/toolcall", "anytok", call("spiffe://other/admin")); code != 200 {
		t.Fatalf("an unbound key may name any agent: %d", code)
	}
	// B192: a bound key's pattern matches only valid SPIFFE ids, so a dot
	// segment, trailing slash or percent-encoding cannot reach another id.
	for _, agent := range []string{"spiffe://acme/bot/../../other/admin", "spiffe://acme/bot/", "spiffe://acme/%2e%2e/x", ""} {
		if code, _ := do(t, srv, "POST", "/v1/toolcall", "apptok", call(agent)); code != http.StatusForbidden {
			t.Errorf("a bound key acted for %q: %d", agent, code)
		}
	}
}

// B401, B460: a key bound to one literal identity acts as that identity
// when the caller names none, on /v1/toolcall, /v1/scan/message and
// /v1/plans as on /v1/scan. A key bound to a pattern names no single
// identity, so an empty agent stays refused.
func TestLiteralBoundKeyActsAsItsIdentity(t *testing.T) {
	a := &API{Principals: ParsePrincipals("bot=littok@spiffe://acme/bot,fleet=globtok@spiffe://acme/*", "")}
	srv, _ := approvalAPI(t, a)
	a.Engine.ToolCalls.Plans = &app.PlanRegistry{Store: &fakes.Plans{}, Clock: fakes.Clock{T: time.Unix(0, 0)}}
	var decidedFor []string
	a.Engine.AgentPolicy = func(agent string) (domain.AgentPolicy, bool) {
		decidedFor = append(decidedFor, agent)
		return domain.AgentPolicy{Name: "p", SessionSource: domain.SessionSourceClient}, true
	}
	for _, c := range []struct {
		name, path, token, body string
		want                    int
	}{
		{"toolcall, literal key", "/v1/toolcall", "littok", `{"agent":"","server":"s","tool":"lookup","arguments":{}}`, http.StatusOK},
		{"toolcall, literal key, no agent field", "/v1/toolcall", "littok", `{"server":"s","tool":"lookup","arguments":{}}`, http.StatusOK},
		{"toolcall, pattern key", "/v1/toolcall", "globtok", `{"agent":"","server":"s","tool":"lookup","arguments":{}}`, http.StatusForbidden},
		{"scan, literal key", "/v1/scan", "littok", `{"content":"hello"}`, http.StatusOK},
		{"scan, pattern key", "/v1/scan", "globtok", `{"content":"hello","attributes":{"spiffe_id":""}}`, http.StatusOK},
		{"message, literal key", "/v1/scan/message", "littok", `{"path":"/x","body":"hi","session":"m1"}`, http.StatusOK},
		{"message, pattern key", "/v1/scan/message", "globtok", `{"path":"/x","body":"hi"}`, http.StatusForbidden},
		{"plan, literal key", "/v1/plans", "littok", `{"session":"p1","tools":["*/lookup_*"]}`, http.StatusCreated},
		{"plan, pattern key", "/v1/plans", "globtok", `{"session":"p2","tools":["*/lookup_*"]}`, http.StatusForbidden},
	} {
		t.Run(c.name, func(t *testing.T) {
			decidedFor = nil
			code, out := do(t, srv, "POST", c.path, c.token, c.body)
			if code != c.want {
				t.Fatalf("status %d (%v), want %d", code, out, c.want)
			}
			other := func(agent string) bool { return agent != "spiffe://acme/bot" }
			if c.path != "/v1/scan" && c.want < 300 && (len(decidedFor) == 0 || slices.ContainsFunc(decidedFor, other)) {
				t.Fatalf("policy looked up for %q, want only the key's identity", decidedFor)
			}
			if c.path == "/v1/plans" && c.want == http.StatusCreated && out["agent"] != "spiffe://acme/bot" {
				t.Fatalf("plan recorded for %v, want the key's identity", out["agent"])
			}
		})
	}
}

// Phase 17.6: the first plan wins, only an approver key replaces it, and a
// call outside the plan needs approval.
func TestPlanConformance(t *testing.T) {
	a := &API{Principals: ParsePrincipals("bot=apptok@spiffe://acme/*", "alice=atok")}
	srv, _ := approvalAPI(t, a)
	a.Engine.ToolCalls.Plans = &app.PlanRegistry{Store: &fakes.Plans{}, Clock: fakes.Clock{T: time.Unix(0, 0)}}
	plan := `{"agent":"spiffe://acme/bot","session":"t1","tools":["*/lookup_*"]}`
	if code, _ := do(t, srv, "POST", "/v1/plans", "apptok", plan); code != http.StatusCreated {
		t.Fatalf("first plan: %d", code)
	}
	if code, _ := do(t, srv, "POST", "/v1/plans", "apptok", `{"agent":"spiffe://acme/bot","session":"t1","tools":["*"]}`); code != http.StatusConflict {
		t.Fatalf("an agent widened its own plan: %d", code)
	}
	if code, _ := do(t, srv, "POST", "/v1/plans", "apptok", `{"agent":"spiffe://acme/bot","session":"t1","tools":["*"],"replace":true}`); code != http.StatusForbidden {
		t.Fatalf("an application key replaced a plan: %d", code)
	}
	call := func(tool string) string {
		return `{"agent":"spiffe://acme/bot","session":"t1","server":"crm","tool":"` + tool + `","arguments":{}}`
	}
	if _, out := do(t, srv, "POST", "/v1/toolcall", "apptok", call("lookup_customer")); out["action"] != "allow" {
		t.Fatalf("in-plan call: %v", out)
	}
	// approvalAPI's fake policy has no plan rule; check the Rego input instead.
	if code, _ := do(t, srv, "POST", "/v1/plans", "atok", `{"agent":"spiffe://acme/bot","session":"t1","tools":["*"],"replace":true}`); code != http.StatusCreated {
		t.Fatalf("approver replacement: %d", code)
	}
}

// Phase 17.9: only approver keys quarantine; the agent is cut off at once;
// every change is audited first, and an unavailable audit log refuses it.
func TestQuarantineKillSwitch(t *testing.T) {
	var recs []domain.AuditRecord
	a := &API{Principals: ParsePrincipals("bot=apptok@spiffe://acme/*", "alice=atok"),
		Audit: func(_ context.Context, r domain.AuditRecord) error { recs = append(recs, r); return nil }}
	srv, _ := approvalAPI(t, a)
	a.Engine.Quarantine = &app.Quarantines{Clock: fakes.Clock{T: time.Unix(0, 0)}}
	q := `{"agent":"spiffe://acme/bot","reason":"goal hijack in ticket 42"}`
	if code, _ := do(t, srv, "POST", "/v1/quarantine", "apptok", q); code != http.StatusForbidden {
		t.Fatalf("an application key quarantined: %d", code)
	}
	if code, _ := do(t, srv, "POST", "/v1/quarantine", "atok", q); code != http.StatusCreated {
		t.Fatalf("approver quarantine: %d", code)
	}
	if _, out := do(t, srv, "POST", "/v1/toolcall", "apptok", `{"agent":"spiffe://acme/bot","server":"s","tool":"lookup","arguments":{}}`); out["action"] != "block" {
		t.Fatalf("quarantined agent tool call: %v", out)
	}
	if _, out := do(t, srv, "POST", "/v1/scan/message", "apptok", `{"path":"/v1/chat/completions","agent":"spiffe://acme/bot","body":"{\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}"}`); out["action"] != "block" {
		t.Fatalf("quarantined agent message: %v", out)
	}
	if code, out := do(t, srv, "GET", "/v1/quarantine", "apptok", ""); code != 200 || len(out["quarantines"].([]any)) != 1 {
		t.Fatalf("list: %d %v", code, out)
	}
	if code, _ := do(t, srv, "DELETE", "/v1/quarantine?agent=spiffe://acme/bot", "atok", ""); code != 200 {
		t.Fatalf("release: %d", code)
	}
	if len(recs) != 2 || recs[0].Action != "agent.quarantine" || recs[0].Actor != "alice" || recs[1].Action != "agent.release" {
		t.Fatalf("audit records: %+v", recs)
	}
	a.Audit = func(context.Context, domain.AuditRecord) error { return errors.New("disk full") }
	if code, _ := do(t, srv, "POST", "/v1/quarantine", "atok", q); code != http.StatusServiceUnavailable {
		t.Fatalf("an unaudited quarantine must be refused: %d", code)
	}
}

func TestRuntimeGrants(t *testing.T) {
	a := &API{Principals: ParsePrincipals("bot=apptok@spiffe://acme/*", "alice=atok")}
	srv, _ := approvalAPI(t, a)
	a.Engine.ToolCalls.Grants = &app.GrantLedger{Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{}}
	g := `{"agent":"spiffe://acme/bot","tools":["crm/refund"],"ttl":"15m","max_calls":1,"session":"t1"}`
	if code, _ := do(t, srv, "POST", "/v1/grants", "apptok", g); code != http.StatusForbidden {
		t.Fatalf("an agent's own key created a grant: %d", code)
	}
	code, out := do(t, srv, "POST", "/v1/grants", "atok", g)
	if code != http.StatusCreated || out["granted_by"] != "alice" {
		t.Fatalf("approver grant: %d %v", code, out)
	}
	if code, _ := do(t, srv, "POST", "/v1/grants", "atok", `{"agent":"spiffe://acme/bot","tools":["x"],"ttl":"soon"}`); code != http.StatusBadRequest {
		t.Fatalf("bad ttl: %d", code)
	}
}

// B560: lifting the runtime quarantine of an agent that an AgentQuarantine
// made by hand still holds is audited as the end of one entry, not as a
// release, and the reply says the agent is still quarantined.
func TestReleaseWhileAHandMadeQuarantineHoldsIsNotARelease(t *testing.T) {
	var recs []domain.AuditRecord
	a := &API{Principals: ParsePrincipals("bot=apptok@spiffe://acme/*", "alice=atok"),
		Audit: func(_ context.Context, r domain.AuditRecord) error { recs = append(recs, r); return nil }}
	srv, _ := approvalAPI(t, a)
	q := &app.Quarantines{Clock: fakes.Clock{T: time.Unix(0, 0)}}
	q.SetSource(func() []domain.Quarantine {
		return []domain.Quarantine{{Agent: "spiffe://acme/bot", By: "AgentQuarantine hold", Source: "crd"}}
	})
	a.Engine.Quarantine = q
	if code, _ := do(t, srv, "POST", "/v1/quarantine", "atok", `{"agent":"spiffe://acme/bot","reason":"hijack"}`); code != http.StatusCreated {
		t.Fatalf("quarantine: %d", code)
	}
	code, out := do(t, srv, "DELETE", "/v1/quarantine?agent=spiffe://acme/bot", "atok", "")
	if code != http.StatusOK || out["still_quarantined_by"] == nil {
		t.Fatalf("release: %d %v", code, out)
	}
	if len(recs) != 2 || recs[1].Action != "agent.quarantine.end" || recs[1].Detail["still_held_by"] != "AgentQuarantine hold" {
		t.Fatalf("audit records: %+v", recs)
	}
	if _, held := q.Get("spiffe://acme/bot"); !held {
		t.Fatal("the AgentQuarantine must still hold the agent")
	}
}
