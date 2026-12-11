package scanapi_test

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/adapters/inbound/httpapi"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
	"github.com/ayege/cigua/sdk/go/scanapi"
)

// claimVectors is sdk/testdata/session-claims.json: claims built with
// openssl that every SDK signer must produce (B234).
type claimVectors struct {
	Key     string `json:"key"`
	KeyID   string `json:"key_id"`
	TTL     int    `json:"ttl"`
	Iat     int64  `json:"iat"`
	Agent   string `json:"agent"`
	Vectors []struct {
		Name, Session, Claim string
		ParentSession        string `json:"parent_session"`
	} `json:"vectors"`
}

func loadVectors(t *testing.T) claimVectors {
	t.Helper()
	b, err := os.ReadFile("../../testdata/session-claims.json")
	if err != nil {
		t.Fatal(err)
	}
	var v claimVectors
	if err := json.Unmarshal(b, &v); err != nil || len(v.Vectors) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	return v
}

// TestSessionSignerMatchesTheVectors (B234): the Go signer writes the bytes
// the openssl vectors hold, with and without a parent, for a session that
// needs escaping, and with a key read from a file with white space around
// it; the guard's verifier accepts each one.
func TestSessionSignerMatchesTheVectors(t *testing.T) {
	v := loadVectors(t)
	iat := time.Unix(v.Iat, 0)
	ids := &app.SessionIdentity{Keys: map[string][]byte{v.KeyID: []byte(v.Key)}, Clock: fakes.Clock{T: iat}}
	pol := domain.AgentPolicy{Name: "p", SessionKeys: []string{v.KeyID}}
	for _, key := range []string{v.Key, "  " + v.Key + "\n"} {
		s, err := scanapi.NewSessionSigner([]byte(key), v.KeyID, time.Duration(v.TTL)*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		for _, vec := range v.Vectors {
			got, err := s.ClaimAt(iat.Add(900*time.Millisecond), v.Agent, vec.Session, scanapi.ClaimParent{Session: vec.ParentSession})
			if err != nil || got != vec.Claim {
				t.Fatalf("%s: %q %v, want %q", vec.Name, got, err, vec.Claim)
			}
			sess, err := ids.Resolve(pol, v.Agent, app.SessionSources{Claim: got}, nil)
			if err != nil || sess.ID != vec.Session || sess.Origin != domain.SessionFromClaim || sess.ParentSession != vec.ParentSession {
				t.Fatalf("%s: the guard resolved %+v %v", vec.Name, sess, err)
			}
		}
	}
	// The parent's agent and the root default to the agent and the parent.
	s, _ := scanapi.NewSessionSigner([]byte(v.Key), v.KeyID, 0)
	got, err := s.ClaimAt(iat, v.Agent, "task-42", scanapi.ClaimParent{Session: "task-41", Agent: v.Agent, Root: "task-41"})
	if err != nil || got != v.Vectors[1].Claim {
		t.Fatalf("explicit parent agent and root: %q %v", got, err)
	}
}

// TestSessionSignerLimitsAreTheGuards: the signer refuses what the guard
// refuses, with the guard's own limits.
func TestSessionSignerLimitsAreTheGuards(t *testing.T) {
	if scanapi.SessionClaimType != app.SessionClaimType || scanapi.MinSessionKeyLen != app.MinSessionKeyLen ||
		scanapi.MaxSessionIDLen != domain.MaxSessionIDLen || scanapi.SessionClaimHeader != guard.SessionClaimHeader ||
		scanapi.SessionHeader != guard.ClientSessionHeader || scanapi.ParentSessionHeader != guard.ClientParentHeader {
		t.Fatal("the SDK's claim constants differ from the guard's")
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	for _, tt := range []struct {
		name  string
		key   []byte
		keyID string
		ttl   time.Duration
	}{
		{"a key shorter than the hash output", key[:31], "k1", 0},
		{"no key id", key, "", 0},
		{"a key id that is not a file name", key, "../k1", 0},
		{"a dot-file key id", key, ".k1", 0},
		{"a ttl under a second", key, "k1", time.Millisecond},
		{"a ttl beyond the guard's bound", key, "k1", 24*time.Hour + time.Second},
	} {
		if _, err := scanapi.NewSessionSigner(tt.key, tt.keyID, tt.ttl); err == nil {
			t.Errorf("%s: accepted", tt.name)
		}
	}
	s, _ := scanapi.NewSessionSigner(key, "k1", 0)
	const agent = "spiffe://acme.dev/ns/support/sa/bot"
	for _, tt := range []struct {
		name, agent, session string
		parent               scanapi.ClaimParent
	}{
		{"no agent", "", "s", scanapi.ClaimParent{}},
		{"no session", agent, "", scanapi.ClaimParent{}},
		{"a control character", agent, "a\tb", scanapi.ClaimParent{}},
		{"a C1 control character", agent, "a\u0085b", scanapi.ClaimParent{}},
		{"too long", agent, strings.Repeat("x", 1025), scanapi.ClaimParent{}},
		{"not UTF-8", agent, "a\xffb", scanapi.ClaimParent{}},
		{"a parent agent without a parent session", agent, "s", scanapi.ClaimParent{Agent: agent}},
		{"a root without a parent session", agent, "s", scanapi.ClaimParent{Root: "r"}},
		{"a bad parent session", agent, "s", scanapi.ClaimParent{Session: "a\nb"}},
		{"a root too long", agent, "s", scanapi.ClaimParent{Session: "p", Root: strings.Repeat("x", 1025)}},
	} {
		if _, err := s.Claim(tt.agent, tt.session, tt.parent); err == nil {
			t.Errorf("%s: signed", tt.name)
		}
	}
}

func TestSessionSignerFromEnv(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if s, err := scanapi.SessionSignerFromEnv(env(nil), 0); s != nil || err != nil {
		t.Fatalf("neither set: %v %v", s, err)
	}
	if _, err := scanapi.SessionSignerFromEnv(env(map[string]string{"CIGUA_SESSION_KEY": "0123456789abcdef0123456789abcdef"}), 0); err == nil {
		t.Fatal("a key without an id was accepted")
	}
	s, err := scanapi.SessionSignerFromEnv(env(map[string]string{"CIGUA_SESSION_KEY": "0123456789abcdef0123456789abcdef", "CIGUA_SESSION_KEY_ID": "k1"}), 0)
	if s == nil || err != nil {
		t.Fatalf("both set: %v", err)
	}
}

// TestWithSessionAgainstTheRealAPI: a client bound to a signed session sends
// a fresh claim on every request, and the real Scan API takes its plan's
// session from it; a claim signed with another key is refused, and a
// session the guard would refuse fails in New.
func TestWithSessionAgainstTheRealAPI(t *testing.T) {
	v := loadVectors(t)
	const agent = "spiffe://acme.dev/ns/support/sa/bot"
	allow := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{
		app.RuleToolCall: func(map[string]any) domain.Decision { return domain.Decision{Action: domain.ActionAllow} },
	}}
	clock := fakes.Clock{T: time.Now()}
	api := &httpapi.API{IDs: &fakes.IDGen{}, Principals: httpapi.ParsePrincipals("bot=apptok@"+agent, ""),
		Engine: &guard.Engine{ToolCalls: &app.DecideToolCall{Policy: allow, Plans: &app.PlanRegistry{Store: &fakes.Plans{}, Clock: clock}},
			AgentPolicy: func(string) (domain.AgentPolicy, bool) {
				return domain.AgentPolicy{Name: "p", SessionKeys: []string{v.KeyID}}, true
			},
			Sessions: &app.SessionIdentity{Keys: map[string][]byte{v.KeyID: []byte(v.Key)}, Clock: clock}}}
	srv := httptest.NewServer(api.Handler())
	t.Cleanup(srv.Close)
	ctx := context.Background()

	signer, _ := scanapi.NewSessionSigner([]byte(v.Key), v.KeyID, 0)
	c := client(t, srv.URL, scanapi.WithAPIKey("apptok"), scanapi.WithSession(scanapi.Session{Agent: agent, ID: "task-42", Signer: signer}))
	p, err := c.SubmitPlan(ctx, scanapi.PlanRequest{Agent: agent, Tools: []string{"billing/lookup"}})
	if err != nil || p.Session != "task-42" || p.SessionSource != string(domain.SessionFromClaim) {
		t.Fatalf("plan with a signed session: %+v %v", p, err)
	}

	other, _ := scanapi.NewSessionSigner([]byte("another-key-of-at-least-32-bytes!"), v.KeyID, 0)
	c = client(t, srv.URL, scanapi.WithAPIKey("apptok"), scanapi.WithSession(scanapi.Session{Agent: agent, ID: "task-43", Signer: other}))
	_, err = c.SubmitPlan(ctx, scanapi.PlanRequest{Agent: agent, Tools: []string{"billing/lookup"}})
	refused(t, err, 403)

	for _, s := range []scanapi.Session{{ID: "task-42", Signer: signer}, {Agent: agent, Signer: signer}, {Agent: agent, ID: "a\tb", Signer: signer}} {
		if _, err := scanapi.New(srv.URL, scanapi.WithSession(s)); err == nil {
			t.Errorf("New accepted session %+v", s)
		}
	}
}

// TestSessionHeaders: the headers for a request through the gateway. A
// signer adds a claim that carries the parent; without one the parent is
// the client's own header.
func TestSessionHeaders(t *testing.T) {
	v := loadVectors(t)
	signer, _ := scanapi.NewSessionSigner([]byte(v.Key), v.KeyID, 0)
	h, err := scanapi.Session{Agent: v.Agent, ID: "task-42", ParentSession: "task-41", Signer: signer}.Headers()
	if err != nil || h.Get(scanapi.SessionHeader) != "task-42" || h.Get(scanapi.ParentSessionHeader) != "" ||
		len(strings.Split(h.Get(scanapi.SessionClaimHeader), ".")) != 3 {
		t.Fatalf("signed: %v %v", h, err)
	}
	h, err = scanapi.Session{Agent: v.Agent, ID: "task-42", ParentSession: "task-41"}.Headers()
	if err != nil || h.Get(scanapi.ParentSessionHeader) != "task-41" || h.Get(scanapi.SessionClaimHeader) != "" {
		t.Fatalf("unsigned: %v %v", h, err)
	}
	if h, err := (scanapi.Session{Agent: v.Agent}).Headers(); err != nil || len(h) != 0 {
		t.Fatalf("no session: %v %v", h, err)
	}
}
