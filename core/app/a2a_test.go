package app

import (
	"context"
	"errors"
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

	if got, err := uc.Claim(ctx, alice, "s1", []domain.A2ARef{c1, t1}); err != nil || len(got) != 0 {
		t.Fatalf("first use: %v %v", got, err)
	}
	if b := st.m[t1]; b.Agent != alice || b.Session != "s1" || !b.Created.Equal(t0) || !b.ExpiresAt.Equal(t0.Add(24*time.Hour)) {
		t.Fatalf("binding %+v", b)
	}
	got, err := uc.Claim(ctx, bob, "s9", []domain.A2ARef{t1})
	if err != nil || len(got) != 1 || got[0].Ref != t1 || got[0].Agent != alice {
		t.Fatalf("another identity's use: %v %v", got, err)
	}
	// The same identity in another session is the owner: the session id is
	// the client's (ADR-0044).
	if got, err := uc.Claim(ctx, alice, "s2", []domain.A2ARef{t1}); err != nil || len(got) != 0 {
		t.Fatalf("owner in another session: %v %v", got, err)
	}
	// A refused claim binds nothing: c3 stays free.
	if got, _ := uc.Claim(ctx, bob, "s9", []domain.A2ARef{c3, c1}); len(got) != 1 || got[0].Ref != c1 {
		t.Fatalf("mixed claim: %v", got)
	}
	if _, ok := st.m[c3]; ok {
		t.Fatal("a refused claim bound its free refs")
	}
	// An anonymous caller binds nothing and cannot use a bound ref.
	if got, _ := uc.Claim(ctx, "", "", []domain.A2ARef{c1}); len(got) != 1 {
		t.Fatalf("anonymous use of a bound ref: %v", got)
	}
	if got, _ := uc.Claim(ctx, "", "", []domain.A2ARef{c2}); len(got) != 0 {
		t.Fatalf("anonymous use of a free ref: %v", got)
	}
	if _, ok := st.m[c2]; ok {
		t.Fatal("an anonymous caller bound a ref")
	}
	// The owner's use renews; after the TTL the ref is free again.
	clk.t = t0.Add(20 * time.Hour)
	_, _ = uc.Claim(ctx, alice, "s1", []domain.A2ARef{c1})
	clk.t = t0.Add(30 * time.Hour)
	if got, _ := uc.Claim(ctx, bob, "s9", []domain.A2ARef{c1}); len(got) != 1 {
		t.Fatal("a renewed binding expired at its first expiry")
	}
	if got, _ := uc.Claim(ctx, bob, "s9", []domain.A2ARef{t1}); len(got) != 0 {
		t.Fatal("an expired binding still holds the ref")
	}
}

// TestA2ABindingsFailClosed: a store error or a full store is an error;
// the guard blocks (ADR-0040).
func TestA2ABindingsFailClosed(t *testing.T) {
	ctx := context.Background()
	ref := []domain.A2ARef{{Kind: domain.A2ATask, ID: "t"}}
	broken := &A2ABindings{Store: &memBindings{err: errors.New("down")}, Clock: &stepClock{t: t0}}
	if _, err := broken.Claim(ctx, "a", "", ref); !errors.Is(err, ErrA2ABindingStore) {
		t.Fatalf("store error: %v", err)
	}
	if _, err := broken.Claim(ctx, "", "", ref); !errors.Is(err, ErrA2ABindingStore) {
		t.Fatalf("store error on an anonymous lookup: %v", err)
	}
	full := &A2ABindings{Store: &memBindings{max: 1}, Clock: &stepClock{t: t0}}
	_, _ = full.Claim(ctx, "a", "", []domain.A2ARef{{Kind: domain.A2ATask, ID: "x"}})
	if _, err := full.Claim(ctx, "a", "", ref); !errors.Is(err, ErrA2ABindingsFull) {
		t.Fatalf("full store: %v", err)
	}
	var nilUC *A2ABindings
	if got, err := nilUC.Claim(ctx, "a", "", ref); err != nil || got != nil {
		t.Fatal("no use case: nothing to enforce")
	}
}
