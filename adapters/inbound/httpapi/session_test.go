package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
)

// The session-claim vectors of core/app (sessionid_test.go), built with
// openssl: agent spiffe://acme.dev/ns/support/sa/bot, session task-42, key
// k1, issued 2026-12-08T12:00:00Z, valid 5 minutes; vectorParentClaim
// also names the parent session task-41 of the same agent (act, txn).
const (
	vectorKey   = "0123456789abcdef0123456789abcdef"
	vectorAgent = "spiffe://acme.dev/ns/support/sa/bot"
	vectorClaim = "eyJhbGciOiJIUzI1NiIsImtpZCI6ImsxIiwidHlwIjoiY2lndWEtc2Vzc2lvbitqd3QifQ." +
		"eyJleHAiOjE3OTY3MzE1MDAsImlhdCI6MTc5NjczMTIwMCwic2lkIjoidGFzay00MiIsInN1YiI6InNwaWZmZTovL2FjbWUuZGV2L25zL3N1cHBvcnQvc2EvYm90In0." +
		"veFXwS4glJ31W-2l9ZYb1INgvsyFZoNx9o89ZTXvmig"
	vectorParentClaim = "eyJhbGciOiJIUzI1NiIsImtpZCI6ImsxIiwidHlwIjoiY2lndWEtc2Vzc2lvbitqd3QifQ." +
		"eyJhY3QiOnsic2lkIjoidGFzay00MSIsInN1YiI6InNwaWZmZTovL2FjbWUuZGV2L25zL3N1cHBvcnQvc2EvYm90In0sImV4cCI6MTc5NjczMTUwMCwiaWF0IjoxNzk2NzMxMjAwLCJzaWQiOiJ0YXNrLTQyIiwic3ViIjoic3BpZmZlOi8vYWNtZS5kZXYvbnMvc3VwcG9ydC9zYS9ib3QiLCJ0eG4iOiJ0YXNrLTQxIn0." +
		"YwNIk_Bn4Hf8z6pfgmwfSaLewkUAucM_BwI6X4_iiPA"
)

// decisionsSeen records decision events.
type decisionsSeen struct {
	mu sync.Mutex
	es []domain.DecisionEvent
}

func (d *decisionsSeen) PublishDecisions(_ context.Context, es ...domain.DecisionEvent) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.es = append(d.es, es...)
	return nil
}

func (d *decisionsSeen) last(kind domain.DecisionKind) domain.DecisionEvent {
	d.mu.Lock()
	defer d.mu.Unlock()
	for i := len(d.es) - 1; i >= 0; i-- {
		if d.es[i].Kind == kind {
			return d.es[i]
		}
	}
	return domain.DecisionEvent{}
}

// sessionAPI serves an engine that allows everything and records
// decisions, under the AgentPolicy *pol.
func sessionAPI(t *testing.T, pol *domain.AgentPolicy) (*httptest.Server, *decisionsSeen) {
	t.Helper()
	seen := &decisionsSeen{}
	log := &app.DecisionLog{Publisher: seen, Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{}}
	allow := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{
		app.RuleRuntimeDecision: func(map[string]any) domain.Decision { return domain.Decision{Action: domain.ActionAllow} },
		app.RuleToolCall:        func(map[string]any) domain.Decision { return domain.Decision{Action: domain.ActionAllow} },
	}}
	cat, _ := domain.NewCatalog(nil)
	insp := &app.InspectContent{Detectors: &fakes.Detectors{}, Policy: allow, Catalog: cat, Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{}, Decisions: log}
	a := &API{IDs: &fakes.IDGen{}, Principals: ParsePrincipals("bot=apptok@"+vectorAgent+",task=tasktok@"+vectorAgent+"#ticket-9", ""),
		Engine: &guard.Engine{Inspect: insp, ToolCalls: &app.DecideToolCall{Policy: allow, Inspect: insp, Decisions: log,
			Plans: &app.PlanRegistry{Store: &fakes.Plans{}, Clock: fakes.Clock{T: time.Unix(0, 0)}}},
			AgentPolicy: func(string) (domain.AgentPolicy, bool) { return *pol, true },
			Sessions:    &app.SessionIdentity{Keys: map[string][]byte{"k1": []byte(vectorKey)}, Clock: fakes.Clock{T: time.Unix(1796731200, 0)}}}}
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(srv.Close)
	return srv, seen
}

// TestScanAPISessionIdentity (ADR-0044 decision 1): on the Scan API
// the session comes from a signed claim (X-Cigua-Session-Claim), then from
// the key's task binding; the body's session, or the session attribute of
// /v1/scan, counts only under sessionSource client. Decisions record the
// source, a caller cannot set it, and a refused claim is a 403.
func TestScanAPISessionIdentity(t *testing.T) {
	pol := domain.AgentPolicy{Name: "p", SessionKeys: []string{"k1"}}
	srv, seen := sessionAPI(t, &pol)
	call := `{"agent":"` + vectorAgent + `","session":"chosen","server":"crm","tool":"lookup","arguments":{}}`
	scan := `{"content":"hello","direction":"PROMPT","attributes":{"spiffe_id":"` + vectorAgent + `","session":"chosen","session_source":"claim"}}`
	message := `{"path":"/v1/chat/completions","agent":"` + vectorAgent + `","session":"chosen","body":{"messages":[{"role":"user","content":"hi"}]}}`
	claim := []string{"X-Cigua-Session-Claim", vectorClaim}
	check := func(name string, kind domain.DecisionKind, session string, source domain.SessionOrigin) {
		t.Helper()
		if e := seen.last(kind); e.Session != session || e.SessionSource != source {
			t.Errorf("%s: %s event has session %q from %q, want %q from %q", name, kind, e.Session, e.SessionSource, session, source)
		}
	}
	for _, tt := range []struct {
		path, body string
		kind       domain.DecisionKind
	}{{"/v1/toolcall", call, domain.KindToolCall}, {"/v1/scan", scan, domain.KindInspection}, {"/v1/scan/message", message, domain.KindInspection}} {
		if code, out := do(t, srv, "POST", tt.path, "apptok", tt.body, claim...); code != http.StatusOK {
			t.Fatalf("%s with a claim: %d %v", tt.path, code, out)
		}
		check(tt.path+" with a claim", tt.kind, "task-42", domain.SessionFromClaim)
		if code, _ := do(t, srv, "POST", tt.path, "apptok", tt.body); code != http.StatusOK {
			t.Fatalf("%s without a claim: %d", tt.path, code)
		}
		// The policy names keys, so a request without a claim is unsigned.
		check(tt.path+" without a claim", tt.kind, "", domain.SessionUnsigned)
		if code, _ := do(t, srv, "POST", tt.path, "tasktok", tt.body); code != http.StatusOK {
			t.Fatalf("%s with a task-bound key: %d", tt.path, code)
		}
		check(tt.path+" with a task-bound key", tt.kind, "ticket-9", domain.SessionFromKey)
		if code, out := do(t, srv, "POST", tt.path, "apptok", tt.body, "X-Cigua-Session-Claim", "not.a.claim"); code != http.StatusForbidden {
			t.Fatalf("%s with an invalid claim: want 403, got %d %v", tt.path, code, out)
		}
	}
	pol.SessionSource = domain.SessionSourceClient
	for _, tt := range []struct {
		path, body string
		kind       domain.DecisionKind
	}{{"/v1/toolcall", call, domain.KindToolCall}, {"/v1/scan", scan, domain.KindInspection}, {"/v1/scan/message", message, domain.KindInspection}} {
		if code, _ := do(t, srv, "POST", tt.path, "apptok", tt.body); code != http.StatusOK {
			t.Fatalf("%s under sessionSource client: %d", tt.path, code)
		}
		check(tt.path+" under sessionSource client", tt.kind, "chosen", domain.SessionFromClient)
	}
}

// TestScanAPIParentSession (ADR-0044 amendment): on /v1/toolcall the
// parent session comes from the signed claim (act). Under a policy with
// session keys the body's parent_session is ignored and recorded as
// unsigned; in a key session it counts only if the caller was recorded in
// it (no flow store here: unseen); under sessionSource client it counts.
func TestScanAPIParentSession(t *testing.T) {
	pol := domain.AgentPolicy{Name: "p", SessionKeys: []string{"k1"}}
	srv, seen := sessionAPI(t, &pol)
	call := func(parent string) string {
		return `{"agent":"` + vectorAgent + `","session":"chosen","parent_session":"` + parent + `","server":"crm","tool":"lookup","arguments":{}}`
	}
	for _, tt := range []struct {
		name, token, body string
		hdr               []string
		want              domain.SessionOrigin
	}{
		{"a signed parent", "apptok", call(""), []string{"X-Cigua-Session-Claim", vectorParentClaim}, domain.SessionFromClaim},
		{"the claim's parent wins over the body's", "apptok", call("elsewhere"), []string{"X-Cigua-Session-Claim", vectorParentClaim}, domain.SessionFromClaim},
		{"a body parent next to a claim without one", "apptok", call("elsewhere"), []string{"X-Cigua-Session-Claim", vectorClaim}, domain.SessionUnsigned},
		{"a body parent without a claim", "apptok", call("elsewhere"), nil, domain.SessionUnsigned},
		{"a body parent in a key session, never seen", "tasktok", call("ticket-8"), nil, domain.ParentUnseen},
		{"no parent", "apptok", call(""), []string{"X-Cigua-Session-Claim", vectorClaim}, ""},
	} {
		if code, out := do(t, srv, "POST", "/v1/toolcall", tt.token, tt.body, tt.hdr...); code != http.StatusOK {
			t.Fatalf("%s: %d %v", tt.name, code, out)
		}
		if e := seen.last(domain.KindToolCall); e.ParentSource != tt.want {
			t.Errorf("%s: parent_source %q, want %q", tt.name, e.ParentSource, tt.want)
		}
	}
	// The decision records the signed parent and the claim's root
	// session (txn), for search.
	if code, _ := do(t, srv, "POST", "/v1/toolcall", "apptok", call(""), "X-Cigua-Session-Claim", vectorParentClaim); code != http.StatusOK {
		t.Fatalf("a signed parent: %d", code)
	}
	if e := seen.last(domain.KindToolCall); e.ParentAgent != vectorAgent || e.ParentSession != "task-41" || e.RootSession != "task-41" {
		t.Errorf("a signed parent: parent %q/%q, root %q", e.ParentAgent, e.ParentSession, e.RootSession)
	}
	// A tool call inside a scanned message has the same parent.
	message := `{"agent":"` + vectorAgent + `","path":"/mcp","peer":"crm","body":{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{}}}}`
	if code, out := do(t, srv, "POST", "/v1/scan/message", "apptok", message, "X-Cigua-Session-Claim", vectorParentClaim); code != http.StatusOK {
		t.Fatalf("a message with a signed parent: %d %v", code, out)
	}
	if e := seen.last(domain.KindToolCall); e.Server != "crm" || e.ParentSource != domain.SessionFromClaim || e.ParentSession != "task-41" {
		t.Errorf("a message with a signed parent: server %q, parent %q from %q", e.Server, e.ParentSession, e.ParentSource)
	}
	pol.SessionSource = domain.SessionSourceClient
	if code, _ := do(t, srv, "POST", "/v1/toolcall", "apptok", call("elsewhere")); code != http.StatusOK {
		t.Fatalf("under sessionSource client: %d", code)
	}
	if e := seen.last(domain.KindToolCall); e.ParentSource != domain.SessionFromClient {
		t.Errorf("under sessionSource client: parent_source %q", e.ParentSource)
	}
}

// TestPlanSessionIdentity: /v1/plans takes the session as a call
// does, from the signed claim or the key's task binding; the body's session
// counts only under sessionSource client, and a plan without a session is
// refused.
func TestPlanSessionIdentity(t *testing.T) {
	pol := domain.AgentPolicy{Name: "p", SessionKeys: []string{"k1"}}
	srv, _ := sessionAPI(t, &pol)
	plan := `{"agent":"` + vectorAgent + `","session":"chosen","tools":["crm/*"]}`
	claim := []string{"X-Cigua-Session-Claim", vectorClaim}
	if code, out := do(t, srv, "POST", "/v1/plans", "apptok", plan, claim...); code != http.StatusCreated || out["session"] != "task-42" || out["session_source"] != "claim" {
		t.Fatalf("a plan with a claim: %d %v", code, out)
	}
	if code, out := do(t, srv, "POST", "/v1/plans", "apptok", `{"agent":"`+vectorAgent+`","tools":["*"]}`, claim...); code != http.StatusConflict {
		t.Fatalf("the claim's session already has a plan: %d %v", code, out)
	}
	if code, out := do(t, srv, "POST", "/v1/plans", "apptok", plan); code != http.StatusBadRequest {
		t.Fatalf("no claim: the body's session must not count: %d %v", code, out)
	}
	if code, out := do(t, srv, "POST", "/v1/plans", "tasktok", plan); code != http.StatusCreated || out["session"] != "ticket-9" || out["session_source"] != "key" {
		t.Fatalf("a task-bound key: %d %v", code, out)
	}
	if code, _ := do(t, srv, "POST", "/v1/plans", "apptok", plan, "X-Cigua-Session-Claim", "not.a.claim"); code != http.StatusForbidden {
		t.Fatalf("an invalid claim: %d", code)
	}
	// An application key cannot replace a plan, claim or not.
	if code, _ := do(t, srv, "POST", "/v1/plans", "apptok", `{"agent":"`+vectorAgent+`","session":"task-42","tools":["*"],"replace":true}`, claim...); code != http.StatusForbidden {
		t.Fatalf("an application key replaced a plan: %d", code)
	}
	pol.SessionSource = domain.SessionSourceClient
	if code, out := do(t, srv, "POST", "/v1/plans", "apptok", plan); code != http.StatusCreated || out["session"] != "chosen" || out["session_source"] != "client" {
		t.Fatalf("under sessionSource client: %d %v", code, out)
	}
}

func TestParsePrincipalsTaskBinding(t *testing.T) {
	ps := ParsePrincipals("t=tok@spiffe://acme.dev/ns/support/sa/bot#ticket-9,u=tok2@spiffe://acme.dev/ns/support/*", "")
	want := []Principal{
		{Name: "t", Token: "tok", Agents: "spiffe://acme.dev/ns/support/sa/bot", Task: "ticket-9"},
		{Name: "u", Token: "tok2", Agents: "spiffe://acme.dev/ns/support/*"},
	}
	if len(ps) != len(want) {
		t.Fatalf("got %+v, want %+v", ps, want)
	}
	for i, w := range want {
		if p := ps[i]; p.Name != w.Name || p.Token != w.Token || p.Agents != w.Agents || p.Task != w.Task {
			t.Errorf("principal %d = %+v, want %+v", i, p, w)
		}
	}
	if err := CheckPrincipals(ps); err != nil {
		t.Fatal(err)
	}
	// A task binding that could not be a session id fails at start, not
	// on every call.
	for _, bad := range []string{"t=tok@spiffe://acme.dev/bot#", "t=tok@spiffe://acme.dev/bot#a\tb"} {
		if err := CheckPrincipals(ParsePrincipals(bad, "")); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
}
