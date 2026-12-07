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

// The session-claim vector of core/app (sessionid_test.go), built with
// openssl: agent spiffe://acme.dev/ns/support/sa/bot, session task-42, key
// k1, issued 2026-12-08T12:00:00Z, valid 5 minutes.
const (
	vectorKey   = "0123456789abcdef0123456789abcdef"
	vectorAgent = "spiffe://acme.dev/ns/support/sa/bot"
	vectorClaim = "eyJhbGciOiJIUzI1NiIsImtpZCI6ImsxIiwidHlwIjoiY2lndWEtc2Vzc2lvbitqd3QifQ." +
		"eyJleHAiOjE3OTY3MzE1MDAsImlhdCI6MTc5NjczMTIwMCwic2lkIjoidGFzay00MiIsInN1YiI6InNwaWZmZTovL2FjbWUuZGV2L25zL3N1cHBvcnQvc2EvYm90In0." +
		"veFXwS4glJ31W-2l9ZYb1INgvsyFZoNx9o89ZTXvmig"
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
		Engine: &guard.Engine{Inspect: insp, ToolCalls: &app.DecideToolCall{Policy: allow, Inspect: insp, Decisions: log},
			AgentPolicy: func(string) (domain.AgentPolicy, bool) { return *pol, true },
			Sessions:    &app.SessionIdentity{Keys: map[string][]byte{"k1": []byte(vectorKey)}, Clock: fakes.Clock{T: time.Unix(1796731200, 0)}}}}
	srv := httptest.NewServer(a.Handler())
	t.Cleanup(srv.Close)
	return srv, seen
}

// TestScanAPISessionIdentity (B158, ADR-0044 decision 1): on the Scan API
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
