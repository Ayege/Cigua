package fakes

import (
	"context"
	"sync"
	"time"
)

// PolicyMarks is an in-memory ports.PolicyMarkStore with error injection. It
// passes the flowstoretest contract.
type PolicyMarks struct {
	// Err, if set, is returned by every call; ReadErr by Marks only and
	// RaiseErr by Raise only.
	Err, ReadErr, RaiseErr error

	mu sync.Mutex
	m  map[string]time.Time
}

// Marks implements ports.PolicyMarkStore.
func (s *PolicyMarks) Marks(_ context.Context, dirs []string) (map[string]time.Time, error) {
	if s.Err != nil {
		return nil, s.Err
	}
	if s.ReadErr != nil {
		return nil, s.ReadErr
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]time.Time{}
	for _, d := range dirs {
		if at, ok := s.m[d]; ok {
			out[d] = at
		}
	}
	return out, nil
}

// Raise implements ports.PolicyMarkStore.
func (s *PolicyMarks) Raise(_ context.Context, dir string, at time.Time) (time.Time, error) {
	if s.Err != nil {
		return time.Time{}, s.Err
	}
	if s.RaiseErr != nil {
		return time.Time{}, s.RaiseErr
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]time.Time{}
	}
	if cur, ok := s.m[dir]; ok && !at.After(cur) {
		return cur, nil
	}
	s.m[dir] = at.UTC()
	return s.m[dir], nil
}
