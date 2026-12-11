// Package sessionstoretest is the contract every ports.SessionStore
// implementation must pass (ADR-0036). Import it only from tests.
package sessionstoretest

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

var t0 = time.Date(2026, 12, 10, 9, 0, 0, 123, time.UTC)

// Run runs the SessionStore contract. open returns two handles on one empty
// store: two guard replicas of a shared store, or the same store twice.
func Run(t *testing.T, open func(t *testing.T) (a, b ports.SessionStore)) {
	ctx := context.Background()
	ttl := 30 * time.Minute
	update := func(t *testing.T, s ports.SessionStore, key string, at time.Time, fn func(*domain.SessionState)) domain.SessionState {
		t.Helper()
		st, err := s.Update(ctx, key, at, ttl, fn)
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
					if _, err := s.Update(ctx, "shared", t0, ttl, func(st *domain.SessionState) { st.Blocks = append(st.Blocks, at) }); err != nil {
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

// Same reports whether two states hold the same features; times compare as
// instants, whatever their location.
func Same(x, y domain.SessionState) bool {
	sameTimes := func(a, b []time.Time) bool { return slices.EqualFunc(a, b, time.Time.Equal) }
	return x.Last.Equal(y.Last) && x.Link == y.Link && sameTimes(x.Blocks, y.Blocks) && sameTimes(x.Exfil, y.Exfil) &&
		slices.EqualFunc(x.Turns, y.Turns, func(a, b domain.SessionTurn) bool {
			return a.At.Equal(b.At) && a.Hash == b.Hash && a.Direction == b.Direction && a.Level == b.Level
		})
}
