package app

import (
	"context"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

// spendGrant finds the grant that covers c and uses it.
func spendGrant(l *GrantLedger, pol domain.AgentPolicy, c domain.ToolCall) bool {
	g, ok := l.Find(pol, c)
	return ok && l.Use(context.Background(), g, c)
}

// TestSharedGrantLedger (SEC-01, ADR-0027): with a shared store, a runtime
// grant created on one replica covers calls on every replica until it
// expires, maxCalls and the TTL since first use count across replicas, and
// a store that fails fails closed: no grant covers the call and no use is
// claimed.
func TestSharedGrantLedger(t *testing.T) {
	clk := &fakes.Clock{T: t0}
	st := &fakes.Grants{}
	a := &GrantLedger{Clock: clk, IDs: &fakes.IDGen{}, Store: st}
	b := &GrantLedger{Clock: clk, IDs: &fakes.IDGen{}, Store: st}
	none := domain.AgentPolicy{}
	refund := domain.ToolCall{Agent: "spiffe://a/bot", Session: "s1", Server: "crm", Tool: "refund"}
	if _, err := a.Create(domain.Grant{Agent: refund.Agent, Tools: []domain.ToolRule{{Tool: "refund"}}, TTL: time.Hour, MaxCalls: 2}, "alice"); err != nil {
		t.Fatal(err)
	}
	if !spendGrant(b, none, refund) || !spendGrant(a, none, refund) {
		t.Fatal("two calls fit a budget of 2, on either replica")
	}
	if spendGrant(a, none, refund) || spendGrant(b, none, refund) {
		t.Fatal("maxCalls must count across replicas")
	}
	other := refund
	other.Agent = "spiffe://a/other"
	if _, ok := b.Find(none, other); ok {
		t.Fatal("a runtime grant covers its agent only")
	}

	pol := domain.AgentPolicy{Grants: []domain.Grant{{ID: "p/read", Tools: []domain.ToolRule{{Server: "crm", Tool: "lookup_*"}}, TTL: time.Minute}}}
	lookup := domain.ToolCall{Agent: refund.Agent, Server: "crm", Tool: "lookup_order"}
	if !spendGrant(a, pol, lookup) {
		t.Fatal("the policy grant covers the first call")
	}
	clk.T = t0.Add(2 * time.Minute)
	if spendGrant(b, pol, lookup) {
		t.Fatal("the TTL since first use must count across replicas")
	}

	g, err := a.Create(domain.Grant{Agent: refund.Agent, Tools: []domain.ToolRule{{Tool: "export"}}, TTL: time.Hour}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	export := domain.ToolCall{Agent: refund.Agent, Server: "crm", Tool: "export"}
	st.Err = errStoreDown
	if _, ok := b.Find(none, export); ok {
		t.Fatal("a store error must not cover the call")
	}
	if b.Use(context.Background(), g, export) {
		t.Fatal("a store error must not claim a use")
	}
	if _, err := a.Create(domain.Grant{Agent: refund.Agent, Tools: []domain.ToolRule{{Tool: "export"}}, TTL: time.Hour}, "alice"); err == nil {
		t.Fatal("a grant the store could not keep must be an error")
	}
	st.Err = nil
	if !spendGrant(b, none, export) {
		t.Fatal("the grant covers the call once the store is back")
	}
	clk.T = g.ExpiresAt
	if _, ok := b.Find(none, export); ok {
		t.Fatal("an expired runtime grant covers nothing")
	}
}

// legacyDown fails reads of one counter: the one a grant wrote in an older version.
type legacyDown struct {
	*fakes.Grants
	id string
}

func (s legacyDown) Uses(ctx context.Context, u ports.GrantUse) (int, time.Time, error) {
	if u.GrantID == s.id {
		return 0, time.Time{}, errStoreDown
	}
	return s.Grants.Uses(ctx, u)
}

// TestPolicyGrantNamespaceAndUpgrade: same-name AgentPolicies in two
// policy namespaces spend their own budgets, and on upgrade the counter a
// grant wrote under its old id ("<policy>/<grant>") still counts: a spent
// budget is not spent again, an old counter two namespaces share counts
// against both, its first use starts the TTL, and a failed read of it fails
// closed.
func TestPolicyGrantNamespaceAndUpgrade(t *testing.T) {
	clk := &fakes.Clock{T: t0}
	st := &fakes.Grants{}
	l := &GrantLedger{Clock: clk, IDs: &fakes.IDGen{}, Store: st}
	pol := func(ns string, ttl time.Duration) domain.AgentPolicy {
		return domain.AgentPolicy{Grants: []domain.Grant{{ID: ns + "/support/refund", LegacyID: "support/refund",
			Tools: []domain.ToolRule{{Tool: "refund"}}, MaxCalls: 2, TTL: ttl}}}
	}
	a, b := pol("team-a", 0), pol("team-b", 0)
	fresh := domain.ToolCall{Agent: "spiffe://a/fresh", Server: "crm", Tool: "refund"}
	// Each spend changes the ledger, so the calls are made one by one.
	for call, want := range []bool{true, true, false} {
		if got := spendGrant(l, a, fresh); got != want {
			t.Fatalf("team-a's grant allows 2 calls: call %d allowed = %v", call+1, got)
		}
	}
	for call := range 2 {
		if !spendGrant(l, b, fresh) {
			t.Fatalf("team-b's same-name policy has a budget of its own: call %d refused", call+1)
		}
	}

	// Before the upgrade, one call was spent under the old id.
	old := domain.ToolCall{Agent: "spiffe://a/old", Server: "crm", Tool: "refund"}
	if ok, _ := st.Use(context.Background(), ports.GrantUse{GrantID: "support/refund", Agent: old.Agent}, 2, 0, t0); !ok {
		t.Fatal("seed")
	}
	if !spendGrant(l, a, old) || spendGrant(l, a, old) {
		t.Fatal("the call spent under the old id counts: one call left for team-a")
	}
	if !spendGrant(l, b, old) || spendGrant(l, b, old) {
		t.Fatal("an old counter two namespaces share counts against both")
	}

	// The old counter's first use starts the TTL.
	late := domain.ToolCall{Agent: "spiffe://a/late", Server: "crm", Tool: "refund"}
	if ok, _ := st.Use(context.Background(), ports.GrantUse{GrantID: "support/refund", Agent: late.Agent}, 2, time.Minute, t0); !ok {
		t.Fatal("seed")
	}
	clk.T = t0.Add(2 * time.Minute)
	if _, ok := l.Find(pol("team-a", time.Minute), late); ok {
		t.Fatal("the TTL since the old counter's first use has passed")
	}
	if l.Use(context.Background(), pol("team-a", time.Minute).Grants[0], late) {
		t.Fatal("a use past the old counter's TTL must not be claimed")
	}
	// With both counters, the older first use starts the TTL: a counter
	// begun under the new id does not restart it.
	both := domain.ToolCall{Agent: "spiffe://a/both", Server: "crm", Tool: "refund"}
	if ok, _ := st.Use(context.Background(), ports.GrantUse{GrantID: "support/refund", Agent: both.Agent}, 0, time.Minute, t0); !ok {
		t.Fatal("seed")
	}
	if ok, _ := st.Use(context.Background(), ports.GrantUse{GrantID: "team-a/support/refund", Agent: both.Agent}, 0, time.Minute, clk.T.Add(-30*time.Second)); !ok {
		t.Fatal("seed")
	}
	roomy := pol("team-a", time.Minute)
	roomy.Grants[0].MaxCalls = 5
	if _, ok := l.Find(roomy, both); ok {
		t.Fatal("the TTL since the old counter's first use has passed, whatever the new counter's")
	}

	down := &GrantLedger{Clock: clk, IDs: &fakes.IDGen{}, Store: legacyDown{st, "support/refund"}}
	other := domain.ToolCall{Agent: "spiffe://a/other", Server: "crm", Tool: "refund"}
	if _, ok := down.Find(a, other); ok {
		t.Fatal("a failed read of the old counter must not cover the call")
	}
	if down.Use(context.Background(), a.Grants[0], other) {
		t.Fatal("a failed read of the old counter must not claim a use")
	}
}
