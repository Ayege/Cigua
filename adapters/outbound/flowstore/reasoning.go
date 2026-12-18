package flowstore

import (
	"context"
	"sync"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// ReasoningItems is an in-memory ports.ReasoningItemStore (B208,
// ADR-0049): keyed hashes of the encrypted reasoning items issued to each
// (agent, session, model), each with its own expiry. Expired hashes make
// room; a live hash is never evicted. The state is this replica's, like
// flow state (ADR-0040): another replica, or a restart, does not know the
// items this one issued.
type ReasoningItems struct {
	mu    sync.Mutex
	keys  map[domain.ReasoningKey]map[domain.ValueHash]time.Time
	total int
	// agents counts the hashes each agent holds over all its keys, expired
	// ones included until a sweep, as total does.
	agents map[string]int
}

var _ ports.ReasoningItemStore = (*ReasoningItems)(nil)

// Record implements ports.ReasoningItemStore.
func (s *ReasoningItems) Record(_ context.Context, key domain.ReasoningKey, hashes []domain.ValueHash, now time.Time, ttl time.Duration, lim ports.ReasoningItemLimits) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keys == nil {
		s.keys = map[domain.ReasoningKey]map[domain.ValueHash]time.Time{}
		s.agents = map[string]int{}
	}
	exp := now.Add(ttl)
	swept := false
	for _, h := range hashes {
		set := s.keys[key]
		if e, ok := set[h]; ok && now.Before(e) {
			if exp.After(e) {
				set[h] = exp // renewed
			}
			continue
		}
		full := func() error {
			if lim.PerKey > 0 && s.live(key, now) >= lim.PerKey {
				return ports.ErrLimit
			}
			if lim.PerAgent > 0 && s.agents[key.Agent] >= lim.PerAgent {
				return ports.ErrLimit
			}
			if lim.Max > 0 && s.total >= lim.Max {
				return ports.ErrCapacity
			}
			return nil
		}
		if full() != nil && !swept {
			s.sweep(now)
			swept = true
		}
		if err := full(); err != nil {
			return err
		}
		set = s.keys[key]
		if set == nil {
			set = map[domain.ValueHash]time.Time{}
			s.keys[key] = set
		}
		if _, ok := set[h]; !ok {
			s.total++ // an expired hash still in the set was counted already
			s.agents[key.Agent]++
		}
		set[h] = exp
	}
	return nil
}

// Known implements ports.ReasoningItemStore.
func (s *ReasoningItems) Known(_ context.Context, key domain.ReasoningKey, hashes []domain.ValueHash, now time.Time) ([]bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]bool, len(hashes))
	set := s.keys[key]
	for i, h := range hashes {
		e, ok := set[h]
		out[i] = ok && now.Before(e)
	}
	return out, nil
}

// live counts the live hashes under key; the caller holds s.mu.
func (s *ReasoningItems) live(key domain.ReasoningKey, now time.Time) int {
	n := 0
	for _, e := range s.keys[key] {
		if now.Before(e) {
			n++
		}
	}
	return n
}

// sweep drops expired hashes and empty keys; the caller holds s.mu.
func (s *ReasoningItems) sweep(now time.Time) {
	for k, set := range s.keys {
		for h, e := range set {
			if !now.Before(e) {
				delete(set, h)
				s.total--
				if s.agents[k.Agent]--; s.agents[k.Agent] == 0 {
					delete(s.agents, k.Agent)
				}
			}
		}
		if len(set) == 0 {
			delete(s.keys, k)
		}
	}
}
