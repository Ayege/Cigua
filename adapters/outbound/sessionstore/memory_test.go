package sessionstore

import (
	"context"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/outbound/sessionstore/sessionstoretest"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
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

// A prompt blocked by another detection counts toward probing across the
// identity's sessions (CG-MT-002) in the memory store too. Record wrote the
// block under the agent's own bound while Assess read the identity record
// under its separate bound, and the memory store keeps the two apart, so the
// block was never counted.
func TestMemoryIdentityProbingCountsRecordedBlocks(t *testing.T) {
	clock := &stepClock{t: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)}
	s := &app.AssessSession{Store: &Memory{}, Catalog: catalog.Default(), Clock: clock}
	prof := domain.DefaultProfile()
	prof.Session = domain.SessionPolicy{Enabled: true, MaxIdentityBlocks: 1}
	prompt := func(session string) domain.Content {
		clock.t = clock.t.Add(time.Second)
		return domain.Content{Direction: domain.DirectionPrompt, Body: []byte("p " + session),
			Attributes: map[string]string{app.AttrAgent: "spiffe://x/a", app.AttrSession: session}}
	}
	c := prompt("s1")
	_, tr, err := s.Assess(context.Background(), prof, c, nil)
	if err != nil {
		t.Fatal(err)
	}
	blocked := domain.Verdict{Action: domain.ActionBlock, Findings: []domain.Finding{{DetectionID: "CG-PI-001", Source: "d"}}}
	if err := s.Record(context.Background(), tr, c, nil, blocked); err != nil {
		t.Fatal(err)
	}
	dets, _, err := s.Assess(context.Background(), prof, prompt("s2"), nil)
	if err != nil || len(dets) == 0 || dets[0].ID != domain.DetectionProbing {
		t.Fatalf("the identity's recorded block was not counted in another session: %+v %v", dets, err)
	}
}

type stepClock struct{ t time.Time }

func (c *stepClock) Now() time.Time { return c.t }
