// Package sessionstore keeps per-session features for assessment across
// turns (ADR-0036) in process memory: bounded, with expiry. State is per
// replica; a shared backend follows the Phase 14 state decision.
package sessionstore

import (
	"container/list"
	"context"
	"sync"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// DefaultMaxSessions bounds the sessions a Memory store keeps.
const DefaultMaxSessions = 50000

// Memory is an in-memory ports.SessionStore. The least recently updated
// session is evicted when MaxSessions is reached; expired sessions are
// dropped when touched or evicted.
type Memory struct {
	// MaxSessions bounds the keys kept (default DefaultMaxSessions).
	MaxSessions int
	// Now is the clock (default time.Now).
	Now func() time.Time

	mu  sync.Mutex
	m   map[string]*list.Element
	lru *list.List // front: most recently updated
}

type entry struct {
	key     string
	state   domain.SessionState
	expires time.Time
}

func (s *Memory) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Update implements ports.SessionStore.
func (s *Memory) Update(_ context.Context, key string, ttl time.Duration, fn func(*domain.SessionState)) (domain.SessionState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m, s.lru = map[string]*list.Element{}, list.New()
	}
	now := s.now()
	el, ok := s.m[key]
	if ok && !now.Before(el.Value.(*entry).expires) {
		s.remove(el)
		ok = false
	}
	if !ok {
		el = s.lru.PushFront(&entry{key: key})
		s.m[key] = el
		maxS := s.MaxSessions
		if maxS <= 0 {
			maxS = DefaultMaxSessions
		}
		for s.lru.Len() > maxS {
			s.remove(s.lru.Back())
		}
	} else {
		s.lru.MoveToFront(el)
	}
	e := el.Value.(*entry)
	fn(&e.state)
	e.expires = now.Add(ttl)
	return copyState(e.state), nil
}

// Len returns the number of sessions kept, expired ones included.
func (s *Memory) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lru == nil {
		return 0
	}
	return s.lru.Len()
}

func (s *Memory) remove(el *list.Element) {
	s.lru.Remove(el)
	delete(s.m, el.Value.(*entry).key)
}

// copyState returns a copy that shares no slices with the stored state.
func copyState(st domain.SessionState) domain.SessionState {
	st.Turns = append([]domain.SessionTurn(nil), st.Turns...)
	st.Blocks = append([]time.Time(nil), st.Blocks...)
	st.Exfil = append([]time.Time(nil), st.Exfil...)
	return st
}
