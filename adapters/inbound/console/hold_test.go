package console

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// holdData is a console whose guard has not read the quarantine store: the
// Scan API lists one entry for agent "*", source guard (core/app.Quarantines).
type holdData struct{ *fakeData }

func (holdData) Quarantines(context.Context) ([]domain.Quarantine, error) {
	return []domain.Quarantine{{Agent: "*", By: "cigua-guard", Source: "guard", Since: time.Now().Add(-time.Minute),
		Reason: "the quarantine store could not be read yet; agent traffic is held until it can be"}}, nil
}

// While a guard holds every agent, the operator sees it on the access
// control page, on the overview and on each agent's page, in words that say
// every agent, not as one agent named "*".
func TestColdStartHoldIsShown(t *testing.T) {
	f := newFake()
	_, h := newServer(t, holdData{f}, Auth{IdentityHeader: "X-User"})
	for path, want := range map[string][]string{
		"/quarantines":    {"every agent", "held"},
		"/":               {"every agent", "held"},
		"/agents/support": {"every agent", "held"},
	} {
		w := do(h, "GET", path, nil, alice)
		if w.Code != 200 {
			t.Fatalf("%s: %d", path, w.Code)
		}
		body := strings.ToLower(w.Body.String())
		for _, s := range want {
			if !strings.Contains(body, s) {
				t.Errorf("%s does not say %q while the guard holds every agent", path, s)
			}
		}
	}
	// The overview must not call the hold "1 agent is quarantined".
	if body := do(h, "GET", "/", nil, alice).Body.String(); strings.Contains(body, "1 agent is quarantined") {
		t.Errorf("the overview calls the hold one quarantined agent")
	}
}

// A filter that matches nothing does not hide the hold, the overview does
// not count it as a quarantined agent, and a quarantine a person made, even
// one for "*" or from source guard alone, is not mistaken for it.
func TestColdStartHoldIsNotAQuarantinedAgent(t *testing.T) {
	hold := domain.Quarantine{Agent: "*", Source: "guard", By: "cigua-guard"}
	v := FilterQuarantines(QuarantinesView{Quarantines: []domain.Quarantine{hold}}, url.Values{"q": {"no-such-agent"}})
	if v.Hold == nil || len(v.Quarantines) != 0 {
		t.Fatalf("filtered view: %+v", v)
	}
	n, held := quarantineCounts([]domain.Quarantine{hold, {Agent: "spiffe://x/a", Source: "api"}})
	if n != 1 || !held {
		t.Fatalf("counts: %d %v", n, held)
	}
	for _, q := range []domain.Quarantine{{Agent: "*", Source: "api"}, {Agent: "*", Source: "crd"}, {Agent: "spiffe://x/a", Source: "guard"}} {
		if q.HoldsAll() {
			t.Errorf("%+v is not the hold", q)
		}
	}
	// A quarantined agent without the hold keeps the old wording.
	_, h := newServer(t, newFake(), Auth{IdentityHeader: "X-User"})
	if body := do(h, "GET", "/", nil, alice).Body.String(); !strings.Contains(body, "1 agent is quarantined") || strings.Contains(body, "Every agent is held") {
		t.Errorf("overview with one quarantined agent: %s", body)
	}
}
