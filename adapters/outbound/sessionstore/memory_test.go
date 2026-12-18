package sessionstore

import (
	"context"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/outbound/sessionstore/sessionstoretest"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

var _ ports.SessionStore = (*Memory)(nil)

func TestMemoryContract(t *testing.T) {
	sessionstoretest.Run(t, func(*testing.T) (a, b ports.SessionStore) {
		s := &Memory{}
		return s, s
	})
}

func TestMemoryPerAgentContract(t *testing.T) {
	sessionstoretest.PerAgent(t, func(_ *testing.T, perAgent int) (a, b ports.SessionStore) {
		s := &Memory{MaxPerAgent: perAgent}
		return s, s
	})
}

func addTurn(st *domain.SessionState) {
	st.Turns = append(st.Turns, domain.SessionTurn{Hash: [16]byte{1}})
}

func TestMemoryEviction(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	s := &Memory{MaxSessions: 2}
	update := func(key string, fn func(*domain.SessionState)) domain.SessionState {
		t.Helper()
		st, err := s.Update(context.Background(), "spiffe://x/a", key, now, time.Minute, fn)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	update("b", addTurn)
	update("a", addTurn) // a is now the most recent
	update("c", addTurn) // evicts b
	if s.Len() != 2 {
		t.Fatalf("len = %d, want 2", s.Len())
	}
	// Checking a key updates it, so check the survivor first.
	if st := update("a", func(*domain.SessionState) {}); len(st.Turns) == 0 {
		t.Fatal("recently updated session evicted")
	}
	if st := update("b", func(*domain.SessionState) {}); len(st.Turns) != 0 {
		t.Fatal("least recently updated session not evicted")
	}
}
