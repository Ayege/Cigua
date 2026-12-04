package flowstore

import (
	"context"
	"sync"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Plans is an in-memory ports.PlanStore. Expired plans make room; a live
// plan is never evicted.
type Plans struct {
	mu       sync.Mutex
	plans    map[planKey]domain.Plan
	perAgent map[string]int
}

var _ ports.PlanStore = (*Plans)(nil)

type planKey struct{ agent, session string }

// Create implements ports.PlanStore.
func (s *Plans) Create(_ context.Context, p domain.Plan, now time.Time, lim ports.PlanLimits) (domain.Plan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.init(p)
	if old, ok := s.plans[k]; ok {
		if old.ActiveAt(now) {
			return old, ports.ErrExists
		}
		s.remove(k, old)
	}
	return s.insert(k, p, now, lim)
}

// Replace implements ports.PlanStore.
func (s *Plans) Replace(_ context.Context, p domain.Plan, now time.Time, lim ports.PlanLimits) (domain.Plan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.init(p)
	if old, ok := s.plans[k]; ok {
		if old.ActiveAt(now) {
			s.plans[k] = p // same key: the counts do not change
			return p, nil
		}
		s.remove(k, old)
	}
	return s.insert(k, p, now, lim)
}

// Get implements ports.PlanStore.
func (s *Plans) Get(_ context.Context, agent, session string, now time.Time) (domain.Plan, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.plans[planKey{agent, session}]
	if !ok || !p.ActiveAt(now) {
		return domain.Plan{}, false, nil
	}
	return p, true, nil
}

func (s *Plans) init(p domain.Plan) planKey {
	if s.plans == nil {
		s.plans, s.perAgent = map[planKey]domain.Plan{}, map[string]int{}
	}
	return planKey{p.Agent, p.Session}
}

// insert adds a plan under a new key, within the limits; the caller holds s.mu.
func (s *Plans) insert(k planKey, p domain.Plan, now time.Time, lim ports.PlanLimits) (domain.Plan, error) {
	full := func() error {
		if lim.PerAgent > 0 && s.perAgent[p.Agent] >= lim.PerAgent {
			return ports.ErrLimit
		}
		if lim.Max > 0 && len(s.plans) >= lim.Max {
			return ports.ErrCapacity
		}
		return nil
	}
	if full() != nil {
		s.sweep(now)
		if err := full(); err != nil {
			return p, err
		}
	}
	s.plans[k] = p
	s.perAgent[p.Agent]++
	return p, nil
}

func (s *Plans) remove(k planKey, p domain.Plan) {
	delete(s.plans, k)
	if s.perAgent[p.Agent]--; s.perAgent[p.Agent] <= 0 {
		delete(s.perAgent, p.Agent)
	}
}

func (s *Plans) sweep(now time.Time) {
	for k, p := range s.plans {
		if !p.ActiveAt(now) {
			s.remove(k, p)
		}
	}
}
