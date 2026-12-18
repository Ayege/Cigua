// Package sessionstore keeps per-session features for assessment across
// turns (ADR-0036) in process memory: bounded, with expiry. State is per
// replica; the shared backend is the flow store's JetStream bucket
// (adapters/outbound/flowstore/jetstream, ADR-0041).
package sessionstore

import (
	"cmp"
	"container/list"
	"context"
	"sync"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// DefaultMaxSessions bounds the sessions a Memory store keeps.
const DefaultMaxSessions = 50000

// Memory is an in-memory ports.SessionStore. The least recently updated
// session is evicted when MaxSessions is reached; expired sessions are
// dropped when touched or evicted. One agent keeps at most MaxPerAgent live
// keys (B505): a new key past it is refused with ports.ErrLimit once the
// agent's expired keys are dropped, so one identity cannot evict the
// others' sessions.
type Memory struct {
	// MaxSessions bounds the keys kept (default DefaultMaxSessions).
	MaxSessions int
	// MaxPerAgent bounds the live keys of one agent (default
	// app.DefaultSessionMaxPerAgent).
	MaxPerAgent int

	mu     sync.Mutex
	m      map[string]*list.Element
	lru    *list.List            // front: most recently updated
	agents map[string]*list.List // per agent, its entries' elements in lru, front: most recent
}

type entry struct {
	key, agent string
	state      domain.SessionState
	expires    time.Time
	own        *list.Element // this entry in agents[agent]
}

// Update implements ports.SessionStore.
func (s *Memory) Update(_ context.Context, agent, key string, now time.Time, ttl time.Duration, fn func(*domain.SessionState)) (domain.SessionState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m, s.lru, s.agents = map[string]*list.Element{}, list.New(), map[string]*list.List{}
	}
	// The key is the agent's own: two agents never share one.
	mk := agent + "\x00" + key
	el, ok := s.m[mk]
	if ok && !now.Before(el.Value.(*entry).expires) {
		s.remove(el)
		ok = false
	}
	if ok {
		e := el.Value.(*entry)
		s.lru.MoveToFront(el)
		s.agents[agent].MoveToFront(e.own)
	} else {
		if !s.room(agent, now) {
			return domain.SessionState{}, ports.ErrLimit
		}
		el = s.lru.PushFront(&entry{key: mk, agent: agent})
		s.m[mk] = el
		own := s.agents[agent]
		if own == nil {
			own = list.New()
			s.agents[agent] = own
		}
		el.Value.(*entry).own = own.PushFront(el)
		for s.lru.Len() > cmp.Or(max(s.MaxSessions, 0), DefaultMaxSessions) {
			s.remove(s.lru.Back())
		}
	}
	e := el.Value.(*entry)
	fn(&e.state)
	e.expires = now.Add(ttl)
	return copyState(e.state), nil
}

// room reports whether agent may add a key: its least recently updated
// keys that expired are dropped first. A key updated less recently than a
// live one expires first unless profiles set other TTLs; one that does not
// is dropped when touched or evicted, so the bound over-counts, never
// under-counts.
func (s *Memory) room(agent string, now time.Time) bool {
	own := s.agents[agent]
	if own == nil {
		return true
	}
	for own.Len() > 0 {
		el := own.Back().Value.(*list.Element)
		if now.Before(el.Value.(*entry).expires) {
			break
		}
		s.remove(el)
	}
	return own.Len() < cmp.Or(max(s.MaxPerAgent, 0), app.DefaultSessionMaxPerAgent)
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
	e := el.Value.(*entry)
	s.lru.Remove(el)
	delete(s.m, e.key)
	if own := s.agents[e.agent]; own != nil {
		own.Remove(e.own)
		if own.Len() == 0 {
			delete(s.agents, e.agent)
		}
	}
}

// copyState returns a copy that shares no slices with the stored state.
func copyState(st domain.SessionState) domain.SessionState {
	st.Turns = append([]domain.SessionTurn(nil), st.Turns...)
	st.Blocks = append([]time.Time(nil), st.Blocks...)
	st.Exfil = append([]time.Time(nil), st.Exfil...)
	return st
}
