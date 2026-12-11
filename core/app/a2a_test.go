package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// memBindings is a minimal ports.A2ABindingStore for the use-case tests,
// with error injection. The real adapter passes flowstoretest.
type memBindings struct {
	m   map[domain.A2ARef]domain.A2ABinding
	err error
	max int
}

func (s *memBindings) Bind(_ context.Context, b domain.A2ABinding, now time.Time, lim ports.A2ABindingLimits) (domain.A2ABinding, error) {
	if s.err != nil {
		return b, s.err
	}
	if s.m == nil {
		s.m = map[domain.A2ARef]domain.A2ABinding{}
	}
	if old, ok := s.m[b.Ref]; ok && old.ActiveAt(now) {
		if old.Agent == b.Agent {
			old.ExpiresAt = b.ExpiresAt
			s.m[b.Ref] = old
		}
		return old, nil
	}
	if s.max > 0 && len(s.m) >= s.max {
		return b, ports.ErrCapacity
	}
	s.m[b.Ref] = b
	return b, nil
}

func (s *memBindings) Get(_ context.Context, ref domain.A2ARef, now time.Time) (domain.A2ABinding, bool, error) {
	if s.err != nil {
		return domain.A2ABinding{}, false, s.err
	}
	b, ok := s.m[ref]
	return b, ok && b.ActiveAt(now), nil
}

// TestA2ABindingsRefuseAnotherIdentity (B209): a context or task is bound to
// the identity that first used it; another identity's use is a conflict.
func TestA2ABindingsRefuseAnotherIdentity(t *testing.T) {
	ctx := context.Background()
	st := &memBindings{}
	clk := &stepClock{t: t0}
	uc := &A2ABindings{Store: st, Clock: clk}
	c1 := domain.A2ARef{Kind: domain.A2AContext, ID: "c1"}
	t1 := domain.A2ARef{Kind: domain.A2ATask, ID: "t1"}
	c2 := domain.A2ARef{Kind: domain.A2AContext, ID: "c2"}
	c3 := domain.A2ARef{Kind: domain.A2AContext, ID: "c3"}
	const alice, bob = "spiffe://x/alice", "spiffe://x/bob"

	if got, err := uc.Claim(ctx, A2ACaller{Agent: alice, Session: "s1"}, []domain.A2ARef{c1, t1}); err != nil || len(got) != 0 {
		t.Fatalf("first use: %v %v", got, err)
	}
	if b := st.m[t1]; b.Agent != alice || b.Session != "s1" || !b.Created.Equal(t0) || !b.ExpiresAt.Equal(t0.Add(24*time.Hour)) {
		t.Fatalf("binding %+v", b)
	}
	got, err := uc.Claim(ctx, A2ACaller{Agent: bob, Session: "s9"}, []domain.A2ARef{t1})
	if err != nil || len(got) != 1 || got[0].Ref != t1 || got[0].Agent != alice {
		t.Fatalf("another identity's use: %v %v", got, err)
	}
	// The same identity in another session is the owner: the session id is
	// the client's (ADR-0044).
	if got, err := uc.Claim(ctx, A2ACaller{Agent: alice, Session: "s2"}, []domain.A2ARef{t1}); err != nil || len(got) != 0 {
		t.Fatalf("owner in another session: %v %v", got, err)
	}
	// A refused claim binds nothing: c3 stays free.
	if got, _ := uc.Claim(ctx, A2ACaller{Agent: bob, Session: "s9"}, []domain.A2ARef{c3, c1}); len(got) != 1 || got[0].Ref != c1 {
		t.Fatalf("mixed claim: %v", got)
	}
	if _, ok := st.m[c3]; ok {
		t.Fatal("a refused claim bound its free refs")
	}
	// An anonymous caller binds nothing and cannot use a bound ref.
	if got, _ := uc.Claim(ctx, A2ACaller{}, []domain.A2ARef{c1}); len(got) != 1 {
		t.Fatalf("anonymous use of a bound ref: %v", got)
	}
	if got, _ := uc.Claim(ctx, A2ACaller{}, []domain.A2ARef{c2}); len(got) != 0 {
		t.Fatalf("anonymous use of a free ref: %v", got)
	}
	if _, ok := st.m[c2]; ok {
		t.Fatal("an anonymous caller bound a ref")
	}
	// The owner's use renews; after the TTL the ref is free again.
	clk.t = t0.Add(20 * time.Hour)
	_, _ = uc.Claim(ctx, A2ACaller{Agent: alice, Session: "s1"}, []domain.A2ARef{c1})
	clk.t = t0.Add(30 * time.Hour)
	if got, _ := uc.Claim(ctx, A2ACaller{Agent: bob, Session: "s9"}, []domain.A2ARef{c1}); len(got) != 1 {
		t.Fatal("a renewed binding expired at its first expiry")
	}
	if got, _ := uc.Claim(ctx, A2ACaller{Agent: bob, Session: "s9"}, []domain.A2ARef{t1}); len(got) != 0 {
		t.Fatal("an expired binding still holds the ref")
	}
}

// TestA2ABindingsPerSession (B236): a PerSession caller owns only what it
// bound in its own session; an identity-wide caller of the same identity
// still owns it, and a PerSession caller without a session binds nothing.
func TestA2ABindingsPerSession(t *testing.T) {
	ctx := context.Background()
	t1 := domain.A2ARef{Kind: domain.A2ATask, ID: "t1"}
	free := domain.A2ARef{Kind: domain.A2ATask, ID: "free"}
	const alice, bob = "spiffe://x/alice", "spiffe://x/bob"
	st := &memBindings{}
	uc := &A2ABindings{Store: st, Clock: &stepClock{t: t0}}
	if got, err := uc.Claim(ctx, A2ACaller{Agent: alice, Session: "s1", PerSession: true}, []domain.A2ARef{t1}); err != nil || len(got) != 0 {
		t.Fatalf("first use: %v %v", got, err)
	}
	for _, c := range []struct {
		name   string
		caller A2ACaller
		owner  bool
	}{
		{"the same session", A2ACaller{Agent: alice, Session: "s1", PerSession: true}, true},
		{"another session", A2ACaller{Agent: alice, Session: "s2", PerSession: true}, false},
		{"no session", A2ACaller{Agent: alice, PerSession: true}, false},
		{"another identity, same session id", A2ACaller{Agent: bob, Session: "s1", PerSession: true}, false},
		{"the identity, bound identity-wide", A2ACaller{Agent: alice, Session: "s2"}, true},
	} {
		got, err := uc.Check(ctx, c.caller, []domain.A2ARef{t1})
		if err != nil || (len(got) == 0) != c.owner {
			t.Errorf("%s: others %v, %v; want owner %v", c.name, got, err, c.owner)
		}
	}
	if got, err := uc.Claim(ctx, A2ACaller{Agent: alice, PerSession: true}, []domain.A2ARef{free}); err != nil || len(got) != 0 || st.m[free].Agent != "" {
		t.Fatalf("a per-session caller without a session bound %+v (%v %v)", st.m[free], got, err)
	}
}

// TestA2ABindingsFailClosed: a store error or a full store is an error;
// the guard blocks (ADR-0040).
func TestA2ABindingsFailClosed(t *testing.T) {
	ctx := context.Background()
	ref := []domain.A2ARef{{Kind: domain.A2ATask, ID: "t"}}
	broken := &A2ABindings{Store: &memBindings{err: errors.New("down")}, Clock: &stepClock{t: t0}}
	if _, err := broken.Claim(ctx, A2ACaller{Agent: "a"}, ref); !errors.Is(err, ErrA2ABindingStore) {
		t.Fatalf("store error: %v", err)
	}
	if _, err := broken.Claim(ctx, A2ACaller{}, ref); !errors.Is(err, ErrA2ABindingStore) {
		t.Fatalf("store error on an anonymous lookup: %v", err)
	}
	full := &A2ABindings{Store: &memBindings{max: 1}, Clock: &stepClock{t: t0}}
	_, _ = full.Claim(ctx, A2ACaller{Agent: "a"}, []domain.A2ARef{{Kind: domain.A2ATask, ID: "x"}})
	if _, err := full.Claim(ctx, A2ACaller{Agent: "a"}, ref); !errors.Is(err, ErrA2ABindingsFull) {
		t.Fatalf("full store: %v", err)
	}
	var nilUC *A2ABindings
	if got, err := nilUC.Claim(ctx, A2ACaller{Agent: "a"}, ref); err != nil || got != nil {
		t.Fatal("no use case: nothing to enforce")
	}
}

// TestA2ADelegation (ADR-0048 amendment 3): the AgentPolicy of an id's
// owner may list identities that use its ids. A delegate's use passes and is
// recorded with the policy's name; the owner keeps the binding, the
// delegate's use does not renew it, and delegation is one hop.
func TestA2ADelegation(t *testing.T) {
	ctx := context.Background()
	const supervisor, worker, helper, mallory = "spiffe://x/supervisor", "spiffe://x/worker", "spiffe://x/helper", "spiffe://x/mallory"
	policies := map[string]domain.AgentPolicy{
		supervisor: {Name: "supervisors", A2ADelegates: []string{"spiffe://x/worker"}},
		worker:     {Name: "workers", A2ADelegates: []string{"spiffe://x/helper"}},
	}
	task := domain.A2ARef{Kind: domain.A2ATask, ID: "t1"}
	free := domain.A2ARef{Kind: domain.A2ATask, ID: "t2"}
	st := &memBindings{}
	clk := &stepClock{t: t0}
	sink := &decisionSink{}
	uc := &A2ABindings{Store: st, Clock: clk, Decisions: &DecisionLog{Publisher: sink},
		Policy: func(agent string) (domain.AgentPolicy, bool) { p, ok := policies[agent]; return p, ok }}
	if got, err := uc.Claim(ctx, A2ACaller{Agent: supervisor, Session: "s1"}, []domain.A2ARef{task}); err != nil || len(got) != 0 {
		t.Fatalf("the supervisor's first use: %v %v", got, err)
	}
	clk.t = t0.Add(20 * time.Hour)
	w := A2ACaller{Agent: worker, Session: "w1", Exchange: domain.Content{RequestID: "r1", Direction: domain.DirectionPrompt, Protocol: domain.ProtocolA2A,
		Attributes: map[string]string{AttrAgent: worker, AttrSession: "w1", "route": "agents"}, UntrustedInputs: []string{"x-cigua-route=admin"}}}
	if got, err := uc.Claim(ctx, w, []domain.A2ARef{task, free}); err != nil || len(got) != 0 {
		t.Fatalf("the delegate's use: %v %v", got, err)
	}
	if b := st.m[task]; b.Agent != supervisor || !b.ExpiresAt.Equal(t0.Add(24*time.Hour)) {
		t.Fatalf("the delegate's use took or renewed the binding: %+v", b)
	}
	if b := st.m[free]; b.Agent != worker {
		t.Fatalf("a free id named with a delegated one binds to the delegate: %+v", b)
	}
	if len(sink.events) != 1 {
		t.Fatalf("want one a2a_delegated decision, got %+v", sink.events)
	}
	if e := sink.events[0]; e.Kind != domain.KindA2ADelegated || e.A2ADelegatedBy != "supervisors" || e.Action != domain.ActionAllow ||
		e.Agent != worker || e.Session != "w1" || e.RequestID != "r1" || e.Route != "agents" || e.Protocol != domain.ProtocolA2A ||
		e.Direction != domain.DirectionPrompt || e.Control != domain.ControlPolicy || len(e.UntrustedInputs) != 1 ||
		len(e.Reasons) != 1 || !strings.Contains(e.Reasons[0], `"t1"`) || strings.Contains(e.Reasons[0], supervisor) {
		t.Fatalf("decision %+v", e)
	}
	for _, c := range []struct {
		name   string
		caller A2ACaller
	}{
		{"one hop: the delegate's own delegate", A2ACaller{Agent: helper, Session: "h1"}},
		{"an identity no policy lists", A2ACaller{Agent: mallory, Session: "m1"}},
		{"an anonymous caller", A2ACaller{}},
	} {
		if got, err := uc.Check(ctx, c.caller, []domain.A2ARef{task}); err != nil || len(got) != 1 || got[0].Agent != supervisor {
			t.Errorf("%s: %v %v", c.name, got, err)
		}
	}
	// A refused exchange records no delegated use.
	if got, _ := uc.Claim(ctx, A2ACaller{Agent: worker, Session: "w1"}, []domain.A2ARef{task, {Kind: domain.A2ATask, ID: "x"}}); len(got) != 0 {
		t.Fatalf("setup: %v", got)
	}
	n := len(sink.events)
	st.m[domain.A2ARef{Kind: domain.A2ATask, ID: "m"}] = domain.A2ABinding{Agent: mallory, ExpiresAt: clk.t.Add(time.Hour)}
	if got, _ := uc.Claim(ctx, A2ACaller{Agent: worker, Session: "w1"}, []domain.A2ARef{task, {Kind: domain.A2ATask, ID: "m"}}); len(got) != 1 || len(sink.events) != n {
		t.Fatalf("a refused exchange: others %v, decisions %d (was %d)", got, len(sink.events), n)
	}
	// The owner itself in another session of a per-session binding is not
	// its own delegate.
	policies[supervisor] = domain.AgentPolicy{Name: "supervisors", A2ABinding: domain.A2ABindSession, A2ADelegates: []string{"spiffe://x/*"}}
	if got, _ := uc.Check(ctx, A2ACaller{Agent: supervisor, Session: "s2", PerSession: true}, []domain.A2ARef{task}); len(got) != 1 {
		t.Fatalf("the owner in another session passed as its own delegate: %v", got)
	}
	// Without a policy lookup there is no delegation.
	uc.Policy = nil
	if got, _ := uc.Check(ctx, w, []domain.A2ARef{task}); len(got) != 1 {
		t.Fatalf("no policy lookup: %v", got)
	}
}
