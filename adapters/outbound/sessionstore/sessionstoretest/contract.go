// Package sessionstoretest is the contract every ports.SessionStore
// implementation must pass (ADR-0036). Import it only from tests.
package sessionstoretest

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

var t0 = time.Date(2026, 12, 10, 9, 0, 0, 123, time.UTC)

// agent is the identity whose keys Run writes.
const agent = "spiffe://x/a"

// Run runs the SessionStore contract. open returns two handles on one empty
// store: two guard replicas of a shared store, or the same store twice.
func Run(t *testing.T, open func(t *testing.T) (a, b ports.SessionStore)) {
	ctx := context.Background()
	ttl := 30 * time.Minute
	update := func(t *testing.T, s ports.SessionStore, key string, at time.Time, fn func(*domain.SessionState)) domain.SessionState {
		t.Helper()
		st, err := s.Update(ctx, agent, key, at, ttl, fn)
		if err != nil {
			t.Fatalf("Update: %v", err)
		}
		return st
	}
	read := func(t *testing.T, s ports.SessionStore, key string, at time.Time) domain.SessionState {
		t.Helper()
		return update(t, s, key, at, func(*domain.SessionState) {})
	}
	full := func(st *domain.SessionState) {
		for i, d := range domain.Directions() {
			st.Turns = append(st.Turns, domain.SessionTurn{At: t0.Add(time.Duration(i) * time.Second), Hash: [16]byte{byte(i + 1), 0xEE},
				Direction: d, Level: 0.25 * float64(i)})
		}
		st.Blocks = append(st.Blocks, t0, t0.Add(time.Second))
		st.Exfil = append(st.Exfil, t0.Add(2*time.Second))
		st.Last = t0.Add(3 * time.Second)
		st.Link = "0123456789abcdef0123456789abcdef"
	}
	var want domain.SessionState
	full(&want)

	t.Run("a new key starts empty", func(t *testing.T) {
		a, _ := open(t)
		if st := read(t, a, "s\x00spiffe://x/a\x00s1", t0); !Same(st, domain.SessionState{}) {
			t.Fatalf("got %+v", st)
		}
	})
	t.Run("every field survives and every replica sees it", func(t *testing.T) {
		a, b := open(t)
		if st := update(t, a, "k", t0, full); !Same(st, want) {
			t.Fatalf("Update returned %+v, want %+v", st, want)
		}
		if st := read(t, b, "k", t0.Add(time.Minute)); !Same(st, want) {
			t.Fatalf("the other replica read %+v, want %+v", st, want)
		}
	})
	t.Run("state lives until its ttl after the last update", func(t *testing.T) {
		a, b := open(t)
		update(t, a, "k", t0, full)
		update(t, a, "k", t0.Add(20*time.Minute), func(*domain.SessionState) {}) // renews
		if st := read(t, b, "k", t0.Add(49*time.Minute)); !Same(st, want) {
			t.Fatalf("live state lost: %+v", st)
		}
		if st := read(t, b, "k", t0.Add(80*time.Minute)); !Same(st, domain.SessionState{}) {
			t.Fatalf("expired state kept: %+v", st)
		}
	})
	t.Run("keys are apart", func(t *testing.T) {
		a, _ := open(t)
		update(t, a, "k1", t0, full)
		if st := read(t, a, "k2", t0); !Same(st, domain.SessionState{}) {
			t.Fatalf("k2 holds k1's state: %+v", st)
		}
	})
	t.Run("the caller gets a copy", func(t *testing.T) {
		a, _ := open(t)
		st := update(t, a, "k", t0, full)
		st.Turns[0].Hash[0], st.Blocks[0], st.Exfil[0] = 0, time.Time{}, time.Time{}
		if st := read(t, a, "k", t0); !Same(st, want) {
			t.Fatal("the caller changed the stored state")
		}
	})
	t.Run("concurrent updates from two replicas all count", func(t *testing.T) {
		a, b := open(t)
		const writers, each = 6, 8
		var wg sync.WaitGroup
		errs := make(chan error, writers*each)
		for w := range writers {
			s := a
			if w%2 == 1 {
				s = b
			}
			wg.Go(func() {
				for i := range each {
					at := t0.Add(time.Duration(w*each+i) * time.Millisecond)
					if _, err := s.Update(ctx, agent, "shared", t0, ttl, func(st *domain.SessionState) { st.Blocks = append(st.Blocks, at) }); err != nil {
						errs <- err
					}
				}
			})
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}
		if st := read(t, a, "shared", t0); len(st.Blocks) != writers*each {
			t.Fatalf("lost updates: %d of %d", len(st.Blocks), writers*each)
		}
	})
}

// PerAgent runs the per-identity bound of the contract (B505). open
// returns two handles on one empty store that keeps at most perAgent live
// keys of one agent.
func PerAgent(t *testing.T, open func(t *testing.T, perAgent int) (a, b ports.SessionStore)) {
	ctx := context.Background()
	ttl := 30 * time.Minute
	a, b := open(t, 2)
	upd := func(s ports.SessionStore, agent, key string, at time.Time) error {
		_, err := s.Update(ctx, agent, key, at, ttl, func(st *domain.SessionState) { st.Blocks = append(st.Blocks, at) })
		return err
	}
	const flood, other = "spiffe://x/flood", "spiffe://x/other"
	for _, k := range []string{"k1", "k2"} {
		if err := upd(a, flood, k, t0); err != nil {
			t.Fatalf("key %s within the bound: %v", k, err)
		}
	}
	if err := upd(b, flood, "k3", t0); !errors.Is(err, ports.ErrLimit) {
		t.Fatalf("a third live key of one agent, on another replica: %v, want ErrLimit", err)
	}
	if st, err := b.Update(ctx, flood, "k3", t0, ttl, func(*domain.SessionState) {}); !errors.Is(err, ports.ErrLimit) || !Same(st, domain.SessionState{}) {
		t.Fatalf("a refused key returns no state: %+v, %v", st, err)
	}
	if err := upd(b, flood, "k1", t0.Add(time.Minute)); err != nil {
		t.Fatalf("a live key is never refused: %v", err)
	}
	if err := upd(a, other, "k3", t0); err != nil {
		t.Fatalf("another agent is not held by the first one's bound: %v", err)
	}
	if err := upd(a, "", "k4", t0); err != nil {
		t.Fatalf("the anonymous identity has a bound of its own: %v", err)
	}
	// A shared store may count a key for up to twice its ttl.
	later := t0.Add(3*ttl + time.Minute)
	if err := upd(a, flood, "k3", later); err != nil {
		t.Fatalf("expired keys make room: %v", err)
	}
	t.Run("a session past the bound raises CG-MT-004", func(t *testing.T) {
		assessPastTheBound(t, open)
	})
}

// assessPastTheBound (B505, decided 2026-12-17: fail closed): a turn whose
// session the store refuses at its identity's bound gets CG-MT-004, so the
// profile decides it; the identity still counts its blocks across sessions
// (CG-MT-002), another identity's turns are not touched, a live session of
// the identity at its bound is still assessed, and once its keys expire it
// is assessed again.
func assessPastTheBound(t *testing.T, open func(t *testing.T, perAgent int) (a, b ports.SessionStore)) {
	ctx := context.Background()
	a, b := open(t, 2)
	clock := &stepClock{t: t0}
	assess := func(s ports.SessionStore) *app.AssessSession {
		return &app.AssessSession{Store: s, Catalog: catalog.Default(), Clock: clock}
	}
	ra, rb := assess(a), assess(b)
	prof := domain.DefaultProfile()
	prof.Session = domain.SessionPolicy{Enabled: true, MaxIdentityBlocks: 1}
	const flood, other = "spiffe://x/flood", "spiffe://x/other"
	n := 0
	turn := func(r *app.AssessSession, agent, session string) ([]domain.Detection, domain.Content, error) {
		t.Helper()
		n++
		clock.t = clock.t.Add(time.Second)
		c := domain.Content{Direction: domain.DirectionPrompt, Body: []byte(fmt.Sprintf("turn %d", n)),
			Attributes: map[string]string{app.AttrAgent: agent, app.AttrSession: session}}
		dets, _, err := r.Assess(ctx, prof, c, nil)
		return dets, c, err
	}
	has := func(dets []domain.Detection, id domain.DetectionID) bool {
		return slices.ContainsFunc(dets, func(d domain.Detection) bool { return d.ID == id })
	}
	for _, s := range []string{"f1", "f2"} {
		if dets, _, err := turn(ra, flood, s); err != nil || has(dets, domain.DetectionSessionBound) {
			t.Fatalf("%s within the bound: %+v %v", s, dets, err)
		}
	}
	dets, c, err := turn(rb, flood, "f3")
	if !errors.Is(err, ports.ErrLimit) || !has(dets, domain.DetectionSessionBound) {
		t.Fatalf("a session past the bound, on another replica: %+v %v, want CG-MT-004 and ErrLimit", dets, err)
	}
	// A prompt of the refused session blocked by another detection still
	// counts for the identity: its probing is not hidden by the flood.
	_, tr, _ := rb.Assess(ctx, prof, c, nil)
	blocked := domain.Verdict{Action: domain.ActionBlock, Findings: []domain.Finding{{DetectionID: "CG-PI-001", Source: "d"}}}
	if err := rb.Record(ctx, tr, c, nil, blocked); err != nil {
		t.Fatal(err)
	}
	if dets, _, _ := turn(ra, flood, "f4"); !has(dets, domain.DetectionSessionBound) || !has(dets, domain.DetectionProbing) {
		t.Fatalf("the identity's block was not counted past the bound: %+v", dets)
	}
	if dets, _, err := turn(ra, flood, "f1"); err != nil || has(dets, domain.DetectionSessionBound) {
		t.Fatalf("a live session at the bound is still assessed: %+v %v", dets, err)
	}
	if dets, _, err := turn(rb, other, "f3"); err != nil || has(dets, domain.DetectionSessionBound) {
		t.Fatalf("another identity is held by the flood: %+v %v", dets, err)
	}
	// A shared store may count a key for up to twice its TTL.
	clock.t = clock.t.Add(3*prof.Session.WithDefaults().TTL + time.Minute)
	if dets, _, err := turn(ra, flood, "f3"); err != nil || has(dets, domain.DetectionSessionBound) {
		t.Fatalf("after its keys expired: %+v %v", dets, err)
	}
}

type stepClock struct{ t time.Time }

func (c *stepClock) Now() time.Time { return c.t }

// Same reports whether two states hold the same features; times compare as
// instants, whatever their location.
func Same(x, y domain.SessionState) bool {
	sameTimes := func(a, b []time.Time) bool { return slices.EqualFunc(a, b, time.Time.Equal) }
	return x.Last.Equal(y.Last) && x.Link == y.Link && sameTimes(x.Blocks, y.Blocks) && sameTimes(x.Exfil, y.Exfil) &&
		slices.EqualFunc(x.Turns, y.Turns, func(a, b domain.SessionTurn) bool {
			return a.At.Equal(b.At) && a.Hash == b.Hash && a.Direction == b.Direction && a.Level == b.Level
		})
}
