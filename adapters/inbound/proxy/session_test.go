package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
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

// TestLocalGuardSessionIdentity (B158, ADR-0044 decision 1): the local guard
// takes the session from a signed claim, and the client's X-Cigua-Session
// only under sessionSource client. An invalid claim is refused before the
// upstream, and the claim header is not forwarded.
func TestLocalGuardSessionIdentity(t *testing.T) {
	var claimSeen []string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claimSeen = append(claimSeen, r.Header.Get("X-Cigua-Session-Claim"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
	}))
	defer up.Close()
	var session, source string
	det := &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "d"}}, Funcs: map[string]fakes.DetectorFunc{"d": func(_ context.Context, c domain.Content) (ports.DetectResult, error) {
		if c.Direction == domain.DirectionPrompt {
			session, source = c.Attributes[app.AttrSession], c.Attributes[app.AttrSessionSource]
		}
		return ports.DetectResult{}, nil
	}}}
	allow := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{
		app.RuleRuntimeDecision: func(map[string]any) domain.Decision { return domain.Decision{Action: domain.ActionAllow} },
	}}
	cat, _ := domain.NewCatalog(nil)
	pol := domain.AgentPolicy{SessionKeys: []string{"k1"}}
	eng := &guard.Engine{Inspect: &app.InspectContent{Detectors: det, Policy: allow, Catalog: cat, Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{}},
		AgentPolicy: func(string) (domain.AgentPolicy, bool) { return pol, true },
		Sessions:    &app.SessionIdentity{Keys: map[string][]byte{"k1": []byte(vectorKey)}, Clock: fakes.Clock{T: time.Unix(1796731200, 0)}}}
	u, _ := url.Parse(up.URL)
	srv := httptest.NewServer((&Proxy{Engine: eng, Upstream: u, IDs: &fakes.IDGen{}, Agent: vectorAgent}).Handler())
	defer srv.Close()
	post := func(hdr ...string) int {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/chat/completions", strings.NewReader(`{"messages":[{"role":"user","content":"hi"}]}`))
		req.Header.Set("Content-Type", "application/json")
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}

	if code := post("X-Cigua-Session-Claim", vectorClaim, "X-Cigua-Session", "chosen"); code != 200 || session != "task-42" || source != "claim" {
		t.Fatalf("a signed claim: %d, session %q from %q", code, session, source)
	}
	// The policy names keys, so a request without a claim is unsigned.
	if code := post("X-Cigua-Session", "chosen"); code != 200 || session != "" || source != "unsigned" {
		t.Fatalf("the client's header is ignored by default: %d, session %q from %q", code, session, source)
	}
	pol.SessionSource = domain.SessionSourceClient
	if code := post("X-Cigua-Session", "chosen"); code != 200 || session != "chosen" || source != "client" {
		t.Fatalf("the client's header under sessionSource client: %d, session %q from %q", code, session, source)
	}
	calls := len(claimSeen)
	if code := post("X-Cigua-Session-Claim", "not.a.claim"); code != http.StatusForbidden || len(claimSeen) != calls {
		t.Fatalf("an invalid claim must be refused before the upstream: %d", code)
	}
	for _, c := range claimSeen {
		if c != "" {
			t.Fatalf("the claim header reached the upstream: %q", c)
		}
	}
}
