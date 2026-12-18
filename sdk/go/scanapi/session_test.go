package scanapi_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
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
		ParentSession        string               `json:"parent_session"`
		Ancestors            []scanapi.ClaimActor `json:"ancestors"`
	} `json:"vectors"`
	// Keys are key values, each with the claim of the first vector it
	// signs (B483).
	Keys []struct{ Name, Key, Claim string } `json:"keys"`
	// KeyName is the form of a key id and the ids every signer takes and
	// refuses (B511).
	KeyName struct {
		Pattern string   `json:"pattern"`
		MaxLen  int      `json:"max_len"`
		Valid   []string `json:"valid"`
		Invalid []string `json:"invalid"`
	} `json:"key_name"`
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
// the openssl vectors hold, with and without a parent and its ancestors, for
// a session that needs escaping, and with a key read from a file with white
// space around it; the guard's verifier accepts each one and reads the same
// lineage.
func TestSessionSignerMatchesTheVectors(t *testing.T) {
	v := loadVectors(t)
	iat := time.Unix(v.Iat, 0)
	ids := &app.SessionIdentity{Keys: map[string][]byte{v.KeyID: []byte(v.Key)}, Clock: fakes.Clock{T: iat}}
	pol := domain.AgentPolicy{Name: "p", SessionKeys: []string{v.KeyID}}
	// Every agent's policy names the key, so a claim may name another
	// agent as an earlier actor.
	policyOf := func(string) (domain.AgentPolicy, bool) { return pol, true }
	for _, key := range []string{v.Key, "  " + v.Key + "\n"} {
		s, err := scanapi.NewSessionSigner([]byte(key), v.KeyID, time.Duration(v.TTL)*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		for _, vec := range v.Vectors {
			got, err := s.ClaimAt(iat.Add(900*time.Millisecond), v.Agent, vec.Session, scanapi.ClaimParent{Session: vec.ParentSession, Ancestors: vec.Ancestors})
			if err != nil || got != vec.Claim {
				t.Fatalf("%s: %q %v, want %q", vec.Name, got, err, vec.Claim)
			}
			sess, err := ids.Resolve(pol, v.Agent, app.SessionSources{Claim: got}, policyOf)
			if err != nil || sess.ID != vec.Session || sess.Origin != domain.SessionFromClaim || sess.ParentSession != vec.ParentSession ||
				!slices.Equal(ancestors(sess.Ancestors), vec.Ancestors) {
				t.Fatalf("%s: the guard resolved %+v %v", vec.Name, sess, err)
			}
		}
	}
	// The parent's agent defaults to the agent, and the root to the
	// earliest actor's session.
	s, _ := scanapi.NewSessionSigner([]byte(v.Key), v.KeyID, 0)
	for _, vec := range v.Vectors {
		if vec.ParentSession == "" {
			continue
		}
		root := vec.ParentSession
		if n := len(vec.Ancestors); n > 0 {
			root = vec.Ancestors[n-1].Session
		}
		p := scanapi.ClaimParent{Session: vec.ParentSession, Agent: v.Agent, Ancestors: vec.Ancestors, Root: root}
		if got, err := s.ClaimAt(iat, v.Agent, vec.Session, p); err != nil || got != vec.Claim {
			t.Fatalf("%s with an explicit parent agent and root: %q %v", vec.Name, got, err)
		}
	}
}

// TestSessionKeyTrimIsShared (B483): the signer drops only ASCII white
// space around a key, as the guard and the other SDKs do, so a key ending in
// U+00A0 signs with those bytes.
func TestSessionKeyTrimIsShared(t *testing.T) {
	v := loadVectors(t)
	iat := time.Unix(v.Iat, 0)
	if len(v.Keys) == 0 {
		t.Fatal("no key vectors")
	}
	for _, k := range v.Keys {
		s, err := scanapi.NewSessionSigner([]byte(k.Key), v.KeyID, time.Duration(v.TTL)*time.Second)
		if err != nil {
			t.Fatalf("%s: %v", k.Name, err)
		}
		if got, err := s.ClaimAt(iat, v.Agent, v.Vectors[0].Session, scanapi.ClaimParent{}); err != nil || got != k.Claim {
			t.Errorf("%s: %q %v, want %q", k.Name, got, err, k.Claim)
		}
	}
}

// ancestors are a resolved claim's earlier actors as the SDK names them.
func ancestors(keys []domain.ProvenanceKey) []scanapi.ClaimActor {
	var out []scanapi.ClaimActor
	for _, k := range keys {
		out = append(out, scanapi.ClaimActor{Agent: k.Agent, Session: k.Session})
	}
	return out
}

// TestSessionSignerLimitsAreTheGuards: the signer refuses what the guard
// refuses, with the guard's own limits and key name pattern (B484).
func TestSessionSignerLimitsAreTheGuards(t *testing.T) {
	if scanapi.SessionClaimType != app.SessionClaimType || scanapi.MinSessionKeyLen != app.MinSessionKeyLen ||
		scanapi.MaxSessionIDLen != domain.MaxSessionIDLen || scanapi.SessionClaimHeader != guard.SessionClaimHeader ||
		scanapi.SessionHeader != guard.ClientSessionHeader || scanapi.ParentSessionHeader != guard.ClientParentHeader ||
		scanapi.SessionKeyNamePattern != domain.SessionKeyNamePattern {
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
		{"ancestors without a parent session", agent, "s", scanapi.ClaimParent{Ancestors: []scanapi.ClaimActor{{Agent: agent, Session: "p"}}}},
		{"an ancestor without an agent", agent, "s", scanapi.ClaimParent{Session: "p", Ancestors: []scanapi.ClaimActor{{Session: "q"}}}},
		{"a bad ancestor session", agent, "s", scanapi.ClaimParent{Session: "p", Ancestors: []scanapi.ClaimActor{{Agent: agent, Session: "a\tb"}}}},
		{"five actors", agent, "s", scanapi.ClaimParent{Session: "p", Ancestors: chain(agent, scanapi.MaxSessionClaimActors)}},
	} {
		if _, err := s.Claim(tt.agent, tt.session, tt.parent); err == nil {
			t.Errorf("%s: signed", tt.name)
		}
	}
	// The longest chain the signer takes, four actors, is one the guard
	// verifies (it refuses a fifth, TestSessionClaimActChain).
	now := time.Now()
	c, err := s.ClaimAt(now, agent, "s", scanapi.ClaimParent{Session: "p", Ancestors: chain(agent, scanapi.MaxSessionClaimActors-1)})
	if err != nil {
		t.Fatal(err)
	}
	ids := &app.SessionIdentity{Keys: map[string][]byte{"k1": key}, Clock: fakes.Clock{T: now}}
	sess, err := ids.Resolve(domain.AgentPolicy{Name: "p", SessionKeys: []string{"k1"}}, agent, app.SessionSources{Claim: c}, nil)
	if err != nil || len(sess.Ancestors) != scanapi.MaxSessionClaimActors-1 {
		t.Fatalf("four actors: %+v %v", sess, err)
	}
}

// chain is n earlier actors of agent, in sessions a1 to an.
func chain(agent string, n int) []scanapi.ClaimActor {
	out := make([]scanapi.ClaimActor, n)
	for i := range out {
		out[i] = scanapi.ClaimActor{Agent: agent, Session: "a" + strconv.Itoa(i+1)}
	}
	return out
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
	// The claim nests the ancestors (B303); without a signer they are not
	// sent.
	anc := []scanapi.ClaimActor{{Agent: "spiffe://acme.dev/ns/support/sa/planner", Session: "task-40"}}
	h, err = scanapi.Session{Agent: v.Agent, ID: "task-42", ParentSession: "task-41", Ancestors: anc, Signer: signer}.Headers()
	var claim struct {
		Act struct{ Act struct{ Sid, Sub string } }
		Txn string
	}
	if err == nil {
		b, _ := base64.RawURLEncoding.DecodeString(strings.Split(h.Get(scanapi.SessionClaimHeader), ".")[1])
		err = json.Unmarshal(b, &claim)
	}
	if err != nil || claim.Act.Act.Sid != "task-40" || claim.Act.Act.Sub != anc[0].Agent || claim.Txn != "task-40" {
		t.Fatalf("signed with ancestors: %v %+v %v", h, claim, err)
	}
	h, err = scanapi.Session{Agent: v.Agent, ID: "task-42", ParentSession: "task-41", Ancestors: anc}.Headers()
	if err != nil || h.Get(scanapi.ParentSessionHeader) != "task-41" || h.Get(scanapi.SessionClaimHeader) != "" {
		t.Fatalf("unsigned: %v %v", h, err)
	}
	if h, err := (scanapi.Session{Agent: v.Agent}).Headers(); err != nil || len(h) != 0 {
		t.Fatalf("no session: %v %v", h, err)
	}
}

// TestSessionKeyNamesAreTheSharedVectors (B511): the pattern and the ids in
// the shared vectors, which the Python and TypeScript SDKs run too, are the
// ones this signer and the guard's own check take and refuse.
func TestSessionKeyNamesAreTheSharedVectors(t *testing.T) {
	kn := loadVectors(t).KeyName
	for _, p := range []string{scanapi.SessionKeyNamePattern, domain.SessionKeyNamePattern} {
		if kn.Pattern != p {
			t.Fatalf("the vectors' key name pattern %q differs from %q", kn.Pattern, p)
		}
	}
	if kn.MaxLen != 253 {
		t.Fatalf("the vectors' key name length %d", kn.MaxLen)
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	long := strings.Repeat("k", kn.MaxLen+1)
	for _, id := range append(kn.Valid, long[:kn.MaxLen]) {
		if _, err := scanapi.NewSessionSigner(key, id, time.Minute); err != nil || !domain.ValidSessionKeyName(id) {
			t.Errorf("%q: signer %v, guard %v", id, err, domain.ValidSessionKeyName(id))
		}
	}
	for _, id := range append(kn.Invalid, long) {
		if _, err := scanapi.NewSessionSigner(key, id, time.Minute); err == nil || domain.ValidSessionKeyName(id) {
			t.Errorf("%q: signer %v, guard %v, want both to refuse", id, err, domain.ValidSessionKeyName(id))
		}
	}
}
