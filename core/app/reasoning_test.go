package app

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// memReasoning is a minimal ports.ReasoningItemStore for the use-case
// tests, with error injection. The real adapter passes flowstoretest.
type memReasoning struct {
	m        map[domain.ReasoningKey]map[domain.ValueHash]time.Time
	err      error
	recorded int
	lim      ports.ReasoningItemLimits
}

func (s *memReasoning) Record(_ context.Context, k domain.ReasoningKey, hs []domain.ValueHash, now time.Time, ttl time.Duration, lim ports.ReasoningItemLimits) error {
	if s.err != nil {
		return s.err
	}
	s.lim = lim
	if s.m == nil {
		s.m = map[domain.ReasoningKey]map[domain.ValueHash]time.Time{}
	}
	if s.m[k] == nil {
		s.m[k] = map[domain.ValueHash]time.Time{}
	}
	for _, h := range hs {
		s.m[k][h] = now.Add(ttl)
		s.recorded++
	}
	return nil
}

func (s *memReasoning) Known(_ context.Context, k domain.ReasoningKey, hs []domain.ValueHash, now time.Time) ([]bool, error) {
	if s.err != nil {
		return nil, s.err
	}
	out := make([]bool, len(hs))
	for i, h := range hs {
		e, ok := s.m[k][h]
		out[i] = ok && now.Before(e)
	}
	return out, nil
}

// TestReasoningBindings (B208, ADR-0049): an encrypted reasoning item is
// known only to the agent, session and model whose reply carried it, and
// only by its exact value and kind. A known item a request carries again is
// renewed. Expected values are hand-built.
func TestReasoningBindings(t *testing.T) {
	ctx := context.Background()
	st := &memReasoning{}
	clk := &stepClock{t: t0}
	uc := &ReasoningBindings{Store: st, Clock: clk, Key: []byte("k1"), TTL: time.Hour}
	enc := domain.ReasoningItem{Kind: domain.ReasoningOpenAI, Value: "gAAAAABpZ3J5cHRlZA=="}
	sig := domain.ReasoningItem{Kind: domain.ReasoningThinking, Value: "EqQBCgIYAhIM1gbcDa9GJwZA2b"}
	if err := uc.Issue(ctx, "spiffe://a/bot", "s1", "gpt-5", []domain.ReasoningItem{enc, sig}); err != nil {
		t.Fatal(err)
	}
	check := func(agent, session, model string, items ...domain.ReasoningItem) []domain.ReasoningItem {
		t.Helper()
		got, err := uc.Check(ctx, agent, session, model, items)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := check("spiffe://a/bot", "s1", "gpt-5", enc, sig); len(got) != 0 {
		t.Fatalf("items issued to this agent, session and model: %v", got)
	}
	for _, tt := range []struct {
		name                  string
		agent, session, model string
		item                  domain.ReasoningItem
	}{
		{"another model", "spiffe://a/bot", "s1", "gpt-5-mini", enc},
		{"another session", "spiffe://a/bot", "s2", "gpt-5", enc},
		{"another agent", "spiffe://a/other", "s1", "gpt-5", enc},
		{"a changed value", "spiffe://a/bot", "s1", "gpt-5", domain.ReasoningItem{Kind: domain.ReasoningOpenAI, Value: enc.Value + "x"}},
		{"the same value under another kind", "spiffe://a/bot", "s1", "gpt-5", domain.ReasoningItem{Kind: domain.ReasoningRedacted, Value: enc.Value}},
	} {
		if got := check(tt.agent, tt.session, tt.model, tt.item); !slices.Equal(got, []domain.ReasoningItem{tt.item}) {
			t.Errorf("%s: unknown %v, want the item", tt.name, got)
		}
	}
	// Only the unknown items of a request are returned, in order.
	foreign := domain.ReasoningItem{Kind: domain.ReasoningRedacted, Value: "EmwKAhgBEgy3va3pzix/LafPsn4a"}
	if got := check("spiffe://a/bot", "s1", "gpt-5", enc, foreign, sig); !slices.Equal(got, []domain.ReasoningItem{foreign}) {
		t.Fatalf("mixed request: %v", got)
	}
	// A request that carries a known item renews it; nothing else renews.
	clk.t = t0.Add(50 * time.Minute)
	check("spiffe://a/bot", "s1", "gpt-5", enc)
	clk.t = t0.Add(100 * time.Minute)
	if got := check("spiffe://a/bot", "s1", "gpt-5", enc, sig); !slices.Equal(got, []domain.ReasoningItem{sig}) {
		t.Fatalf("after the TTL, only the renewed item is known: %v", got)
	}
	// The store keeps keyed hashes, never values; a different key gives
	// different hashes.
	other := &ReasoningBindings{Key: []byte("k2")}
	if uc.hash(enc) == other.hash(enc) || uc.hash(enc) == uc.hash(sig) {
		t.Fatal("hashes must depend on the key and the item")
	}
	if st.lim.Max != 200000 || st.lim.PerKey != 4096 || st.lim.PerAgent != 20000 {
		t.Fatalf("default limits: %+v", st.lim)
	}
	custom := &ReasoningBindings{Store: st, Clock: &stepClock{t: t0}, MaxItems: 10, MaxPerKey: 3, MaxPerAgent: 5}
	_ = custom.Issue(ctx, "a", "s", "m", []domain.ReasoningItem{enc})
	if want := (ports.ReasoningItemLimits{Max: 10, PerKey: 3, PerAgent: 5}); st.lim != want {
		t.Fatalf("configured limits: %+v, want %+v", st.lim, want)
	}
}

// TestReasoningBindingsErrors: a store failure is returned (the guard then
// flags or, with blocking on, blocks) and counted; a full store is named.
func TestReasoningBindingsErrors(t *testing.T) {
	ctx := context.Background()
	var ops []string
	st := &memReasoning{err: errors.New("down")}
	uc := &ReasoningBindings{Store: st, Clock: &stepClock{t: t0}, OnError: func(op string) { ops = append(ops, op) }}
	item := []domain.ReasoningItem{{Kind: domain.ReasoningOpenAI, Value: "v"}}
	if err := uc.Issue(ctx, "a", "s", "m", item); !errors.Is(err, ErrReasoningStore) {
		t.Fatalf("issue: %v", err)
	}
	if _, err := uc.Check(ctx, "a", "s", "m", item); !errors.Is(err, ErrReasoningStore) {
		t.Fatalf("check: %v", err)
	}
	if !slices.Equal(ops, []string{"record", "known"}) {
		t.Fatalf("ops: %v", ops)
	}
	st.err = ports.ErrCapacity
	if err := uc.Issue(ctx, "a", "s", "m", item); !errors.Is(err, ErrReasoningFull) {
		t.Fatalf("full: %v", err)
	}
	st.err = ports.ErrLimit
	if err := uc.Issue(ctx, "a", "s", "m", item); !errors.Is(err, ErrReasoningKeyFull) {
		t.Fatalf("key full: %v", err)
	}
	// Nothing to do: no store call.
	var nilUC *ReasoningBindings
	if err := nilUC.Issue(ctx, "a", "s", "m", item); err != nil {
		t.Fatal(err)
	}
	if got, err := nilUC.Check(ctx, "a", "s", "m", item); err != nil || got != nil {
		t.Fatal(got, err)
	}
}
