package fakes

import (
	"context"
	"sync"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Sessions is an in-memory ports.SessionStore without expiry.
type Sessions struct {
	mu sync.Mutex
	m  map[string]domain.SessionState
	// Err, if set, is returned by every Update.
	Err error
	// MaxPerAgent, if set, refuses a new key past that many of one agent
	// with ports.ErrLimit, as the real stores' bound does (B505).
	MaxPerAgent int
	agents      map[string]int
}

// Update implements ports.SessionStore.
func (s *Sessions) Update(_ context.Context, agent, key string, _ time.Time, _ time.Duration, fn func(*domain.SessionState)) (domain.SessionState, error) {
	if s.Err != nil {
		return domain.SessionState{}, s.Err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m, s.agents = map[string]domain.SessionState{}, map[string]int{}
	}
	st, ok := s.m[key]
	if !ok {
		if s.MaxPerAgent > 0 && s.agents[agent] >= s.MaxPerAgent {
			return domain.SessionState{}, ports.ErrLimit
		}
		s.agents[agent]++
	}
	fn(&st)
	s.m[key] = st
	return st, nil
}

// Keys returns the stored keys (tests).
func (s *Sessions) Keys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.m))
	for k := range s.m {
		out = append(out, k)
	}
	return out
}

// SessionsSeen is an in-memory ports.SessionSeenStore with expiry and error
// injection. It passes the flowstoretest contract.
type SessionsSeen struct {
	// Err, if set, is returned by every call.
	Err error

	mu sync.Mutex
	m  map[[2]string]time.Time
}

// FirstSeen implements ports.SessionSeenStore.
func (s *SessionsSeen) FirstSeen(_ context.Context, agent, session string, now time.Time, ttl time.Duration) (bool, error) {
	if s.Err != nil {
		return false, s.Err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[[2]string]time.Time{}
	}
	key := [2]string{agent, session}
	if exp, ok := s.m[key]; ok && now.Before(exp) {
		return false, nil
	}
	s.m[key] = now.Add(ttl)
	return true, nil
}
