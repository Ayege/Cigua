package fakes

import (
	"context"
	"sync"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// PlaybookRuns is an in-memory ports.PlaybookRunStore with error injection.
// It passes the flowstoretest contract.
type PlaybookRuns struct {
	// Err, if set, is returned by every call.
	Err error

	mu sync.Mutex
	m  map[string]*domain.PlaybookRuns
}

// Admit implements ports.PlaybookRunStore.
func (s *PlaybookRuns) Admit(_ context.Context, playbook, agent string, now time.Time, window time.Duration, maxRuns int) (domain.PlaybookAdmission, error) {
	if s.Err != nil {
		return 0, s.Err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]*domain.PlaybookRuns{}
	}
	st := s.m[playbook]
	if st == nil {
		st = &domain.PlaybookRuns{}
		s.m[playbook] = st
	}
	return st.Admit(agent, now, window, maxRuns, domain.MaxPlaybookSeen), nil
}
