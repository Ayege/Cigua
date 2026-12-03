package sessionstore

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

var _ ports.SessionStore = (*Memory)(nil)

func mustUpdate(t *testing.T, s *Memory, key string, fn func(*domain.SessionState)) {
	t.Helper()
	if _, err := s.Update(context.Background(), key, time.Minute, fn); err != nil {
		t.Fatal(err)
	}
}

func addTurn(st *domain.SessionState) { st.Turns = append(st.Turns, domain.SessionTurn{Hash: "h"}) }

func TestMemoryExpiryAndEviction(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	s := &Memory{MaxSessions: 2, Now: func() time.Time { return now }}
	ctx := context.Background()
	mustUpdate(t, s, "a", addTurn)
	st, _ := s.Update(ctx, "a", time.Minute, addTurn)
	if len(st.Turns) != 2 {
		t.Fatalf("turns = %d, want 2", len(st.Turns))
	}
	now = now.Add(2 * time.Minute)
	if st, _ = s.Update(ctx, "a", time.Minute, addTurn); len(st.Turns) != 1 {
		t.Fatalf("expired state kept: %d turns", len(st.Turns))
	}
	mustUpdate(t, s, "b", addTurn)
	mustUpdate(t, s, "a", addTurn) // a is now the most recent
	mustUpdate(t, s, "c", addTurn) // evicts b
	if s.Len() != 2 {
		t.Fatalf("len = %d, want 2", s.Len())
	}
	// Checking a key updates it, so check the survivor first.
	if st, _ = s.Update(ctx, "a", time.Minute, func(*domain.SessionState) {}); len(st.Turns) == 0 {
		t.Fatal("recently updated session evicted")
	}
	if st, _ = s.Update(ctx, "b", time.Minute, func(*domain.SessionState) {}); len(st.Turns) != 0 {
		t.Fatal("least recently updated session not evicted")
	}
}

func TestMemoryReturnsACopy(t *testing.T) {
	s := &Memory{}
	st, _ := s.Update(context.Background(), "a", time.Minute, addTurn)
	st.Turns[0].Hash = "changed"
	st, _ = s.Update(context.Background(), "a", time.Minute, func(*domain.SessionState) {})
	if st.Turns[0].Hash != "h" {
		t.Fatal("caller changed the stored state")
	}
}

func TestMemoryConcurrentUpdates(t *testing.T) {
	s := &Memory{}
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				_, _ = s.Update(context.Background(), "shared", time.Minute, addTurn)
				_, _ = s.Update(context.Background(), fmt.Sprint("own", i), time.Minute, addTurn)
			}
		}()
	}
	wg.Wait()
	st, _ := s.Update(context.Background(), "shared", time.Minute, func(*domain.SessionState) {})
	if len(st.Turns) != 1000 {
		t.Fatalf("lost updates: %d of 1000", len(st.Turns))
	}
}
