package flowstore

import (
	"context"
	"sync"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// A2ABindings is an in-memory ports.A2ABindingStore (B209, ADR-0048).
// Expired bindings make room; a live binding is never evicted. The state
// is this replica's, like flow state (ADR-0040).
type A2ABindings struct {
	mu       sync.Mutex
	bindings map[domain.A2ARef]domain.A2ABinding
	perAgent map[string]int
}

var _ ports.A2ABindingStore = (*A2ABindings)(nil)

// Bind implements ports.A2ABindingStore.
func (s *A2ABindings) Bind(_ context.Context, b domain.A2ABinding, now time.Time, lim ports.A2ABindingLimits) (domain.A2ABinding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bindings == nil {
		s.bindings, s.perAgent = map[domain.A2ARef]domain.A2ABinding{}, map[string]int{}
	}
	if old, ok := s.bindings[b.Ref]; ok {
		if old.ActiveAt(now) {
			if old.Agent == b.Agent && b.ExpiresAt.After(old.ExpiresAt) {
				old.ExpiresAt = b.ExpiresAt // the owner's use renews it
				s.bindings[b.Ref] = old
			}
			return old, nil
		}
		s.remove(old)
	}
	full := func() error {
		if lim.PerAgent > 0 && s.perAgent[b.Agent] >= lim.PerAgent {
			return ports.ErrLimit
		}
		if lim.Max > 0 && len(s.bindings) >= lim.Max {
			return ports.ErrCapacity
		}
		return nil
	}
	if full() != nil {
		s.sweep(now)
		if err := full(); err != nil {
			return b, err
		}
	}
	s.bindings[b.Ref] = b
	s.perAgent[b.Agent]++
	return b, nil
}

// Get implements ports.A2ABindingStore.
func (s *A2ABindings) Get(_ context.Context, ref domain.A2ARef, now time.Time) (domain.A2ABinding, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.bindings[ref]
	if !ok || !b.ActiveAt(now) {
		return domain.A2ABinding{}, false, nil
	}
	return b, true, nil
}

// remove drops a binding; the caller holds s.mu.
func (s *A2ABindings) remove(b domain.A2ABinding) {
	delete(s.bindings, b.Ref)
	if s.perAgent[b.Agent]--; s.perAgent[b.Agent] <= 0 {
		delete(s.perAgent, b.Agent)
	}
}

func (s *A2ABindings) sweep(now time.Time) {
	for _, b := range s.bindings {
		if !b.ActiveAt(now) {
			s.remove(b)
		}
	}
}
