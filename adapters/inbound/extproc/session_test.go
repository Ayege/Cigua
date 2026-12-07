package extproc

import (
	"context"
	"slices"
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

// sessionServer is a server whose one detector records the session and
// session source each inspected content carries.
func sessionServer(t *testing.T, pol domain.AgentPolicy) (*Server, *[2]string) {
	t.Helper()
	seen := new([2]string)
	det := &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "d"}}, Funcs: map[string]fakes.DetectorFunc{"d": func(_ context.Context, c domain.Content) (ports.DetectResult, error) {
		seen[0], seen[1] = c.Attributes[app.AttrSession], c.Attributes[app.AttrSessionSource]
		return ports.DetectResult{}, nil
	}}}
	allow := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{
		app.RuleRuntimeDecision: func(map[string]any) domain.Decision { return domain.Decision{Action: domain.ActionAllow} },
	}}
	cat, _ := domain.NewCatalog(nil)
	insp := &app.InspectContent{Detectors: det, Policy: allow, Catalog: cat, Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{}}
	eng := &guard.Engine{Inspect: insp,
		AgentPolicy: func(string) (domain.AgentPolicy, bool) { return pol, true },
		Sessions:    &app.SessionIdentity{Keys: map[string][]byte{"k1": []byte(vectorKey)}, Clock: fakes.Clock{T: time.Unix(1796731200, 0)}}}
	s := New(eng, &fakes.IDGen{})
	// The stream's peer is the authenticated gateway (ADR-0042): only then
	// are identity and session headers read.
	s.Gateway = func(context.Context) bool { return true }
	return s, seen
}

// TestSessionIdentityOnTheGatewayPath (B158, ADR-0044 decision 1): the
// session comes from a claim the framework hook signed, then from the
// gateway header the guard is configured to read; the client's own
// x-cigua-session counts only under sessionSource client. An invalid claim
// is refused at request headers, and a claim never reaches the upstream.
func TestSessionIdentityOnTheGatewayPath(t *testing.T) {
	signed := domain.AgentPolicy{SessionKeys: []string{"k1"}}
	client := domain.AgentPolicy{SessionSource: domain.SessionSourceClient}
	cases := []struct {
		name          string
		pol           domain.AgentPolicy
		sessionHeader string
		hdr           []string
		want, source  string
	}{
		{"the client's header is ignored by default", domain.AgentPolicy{}, "", []string{"x-cigua-session", "chosen"}, "", "client_ignored"},
		{"the client's header under sessionSource client", client, "", []string{"x-cigua-session", "chosen"}, "chosen", "client"},
		{"the gateway's header when configured", domain.AgentPolicy{}, "x-jwt-sid", []string{"x-jwt-sid", "gw-7", "x-cigua-session", "chosen"}, "gw-7", "gateway"},
		{"a gateway header is not read unless configured", domain.AgentPolicy{}, "", []string{"x-jwt-sid", "gw-7"}, "", ""},
		{"a signed claim wins", signed, "x-jwt-sid", []string{"x-cigua-session-claim", vectorClaim, "x-jwt-sid", "gw-7", "x-cigua-session", "chosen"}, "task-42", "claim"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, seen := sessionServer(t, c.pol)
			s.SessionHeader = c.sessionHeader
			hdr := append([]string{":path", chatPath, "x-forwarded-client-cert", "By=spiffe://a/guard;URI=" + vectorAgent}, c.hdr...)
			out := run(t, s, reqHeaders(hdr...), reqBody(`{"messages":[{"role":"user","content":"hi"}]}`))
			if out[1].GetImmediateResponse() != nil {
				t.Fatalf("refused: %v", out[1])
			}
			if seen[0] != c.want || seen[1] != c.source {
				t.Fatalf("session %q from %q, want %q from %q", seen[0], seen[1], c.want, c.source)
			}
			removed := out[0].GetRequestHeaders().GetResponse().GetHeaderMutation().GetRemoveHeaders()
			if claim := slices.Contains(c.hdr, "x-cigua-session-claim"); claim != slices.Contains(removed, "x-cigua-session-claim") {
				t.Fatalf("the claim header must be removed when sent: removed %v", removed)
			}
		})
	}
	t.Run("an invalid claim is refused at headers", func(t *testing.T) {
		s, seen := sessionServer(t, signed)
		out := run(t, s, reqHeaders(":path", chatPath, "x-forwarded-client-cert", "URI=spiffe://acme.dev/ns/support/sa/other",
			"x-cigua-session-claim", vectorClaim, "x-cigua-session", "chosen"))
		ir := out[0].GetImmediateResponse()
		if ir == nil || ir.GetStatus().GetCode() != 403 || seen[0] != "" {
			t.Fatalf("another agent's claim must be refused with 403 before inspection, got %v (session %q)", out[0], seen[0])
		}
	})
}
