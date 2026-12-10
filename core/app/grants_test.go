package app

import (
	"context"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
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
