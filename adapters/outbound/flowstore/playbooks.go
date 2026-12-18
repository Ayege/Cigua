package flowstore

import (
	"context"
	"sync"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// PlaybookRuns is an in-memory ports.PlaybookRunStore (B500): the rate limit
// of response playbooks is this replica's, like flow state (ADR-0040), so N
// replicas allow N times a playbook's maxRuns until they share a store
// (-flow-store=jetstream). The state of a playbook is bounded by
// domain.MaxPlaybookSeen agents and its own window.
type PlaybookRuns struct {
	mu sync.Mutex
	m  map[string]*domain.PlaybookRuns
}

var _ ports.PlaybookRunStore = (*PlaybookRuns)(nil)

// Admit implements ports.PlaybookRunStore.
func (s *PlaybookRuns) Admit(_ context.Context, playbook, agent string, now time.Time, window time.Duration, maxRuns int) (domain.PlaybookAdmission, error) {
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
