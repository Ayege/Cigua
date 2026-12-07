package guard

import (
	"testing"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// TestSessionWithoutAnAgentPolicy (ADR-0044): flow control, plans,
// approvals and grants all need an AgentPolicy, so an identity no policy
// covers keeps the client's session id (multi-turn assessment and the
// credential broker key on it) and the decision says it came from the
// client. A covered agent follows its policy.
func TestSessionWithoutAnAgentPolicy(t *testing.T) {
	in := app.SessionSources{Client: "conv-1"}
	for name, e := range map[string]*Engine{
		"no policy covers the identity": {AgentPolicy: func(string) (domain.AgentPolicy, bool) { return domain.AgentPolicy{}, false }},
		"no agent policies at all":      {},
	} {
		if got, err := e.Session("spiffe://acme.dev/ns/chat/sa/app", in); err != nil || got.ID != "conv-1" || got.Origin != domain.SessionFromClient {
			t.Errorf("%s: got %q from %q (%v), want conv-1 from client", name, got.ID, got.Origin, err)
		}
	}
	covered := &Engine{AgentPolicy: func(string) (domain.AgentPolicy, bool) { return domain.AgentPolicy{Name: "p"}, true }}
	if got, err := covered.Session("spiffe://acme.dev/ns/support/sa/bot", in); err != nil || got.ID != "" || got.Origin != domain.SessionClientIgnored {
		t.Errorf("a covered agent: got %q from %q (%v), want none, client_ignored", got.ID, got.Origin, err)
	}
}
