package fakes

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Provenance is an in-memory ports.ProvenanceStore with label expiry,
// optional bounds and error injection. It passes the same contract as the
// production store (adapters/outbound/flowstore, flowstoretest).
type Provenance struct {
	// MaxSessions, if set, refuses a new session with ports.ErrCapacity
	// while that many sessions are live.
	MaxSessions int
	// MaxValues, if set, saturates a label at that many values.
	MaxValues int
	// RecordErr and LookupErr, if set, are returned by every call.
	RecordErr, LookupErr error

	mu sync.Mutex
	m  map[domain.ProvenanceKey]*[5]provLabel
}

type provLabel struct {
	values    map[domain.ValueHash]struct{}
	expires   time.Time
	saturated bool
	sources   domain.SourceList[domain.ValueHash]
}

func provIndex(l domain.ProvenanceLabel) (int, error) {
	switch l {
	case domain.LabelUntrusted:
		return 0, nil
	case domain.LabelExplains:
		return 1, nil
	case domain.LabelDefinition:
		return 2, nil
	case domain.LabelFlagged:
		return 3, nil
	case domain.LabelGuard:
		return 4, nil
	}
	return 0, fmt.Errorf("fakes: unknown provenance label %d", l)
}

func provLive(s *[5]provLabel, now time.Time) bool {
	for i := range s {
		if s[i].values != nil && now.Before(s[i].expires) {
			return true
		}
	}
	return false
}

// Record implements ports.ProvenanceStore.
func (p *Provenance) Record(_ context.Context, key domain.ProvenanceKey, rec domain.ProvenanceRecord, now time.Time, ttl time.Duration) error {
	if p.RecordErr != nil {
		return p.RecordErr
	}
	idx, err := provIndex(rec.Label)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m = map[domain.ProvenanceKey]*[5]provLabel{}
	}
	s := p.m[key]
	if s != nil && !provLive(s, now) {
		delete(p.m, key)
		s = nil
	}
	if s == nil {
		if p.MaxSessions > 0 {
			for k, o := range p.m {
				if !provLive(o, now) {
					delete(p.m, k)
				}
			}
			if len(p.m) >= p.MaxSessions {
				return ports.ErrCapacity
			}
		}
		s = &[5]provLabel{}
		p.m[key] = s
	}
	l := &s[idx]
	if l.values == nil || !now.Before(l.expires) {
		*l = provLabel{values: map[domain.ValueHash]struct{}{}}
	}
	l.expires = now.Add(ttl)
	for _, h := range rec.Values {
		if p.MaxValues > 0 && len(l.values) >= p.MaxValues {
			if _, ok := l.values[h]; !ok {
				l.saturated = true
				continue
			}
		}
		l.values[h] = struct{}{}
	}
	for _, src := range rec.Sources {
		l.sources.Add(src.Source, src.Values, func(h domain.ValueHash) bool { _, ok := l.values[h]; return ok })
	}
	return nil
}

// Lookup implements ports.ProvenanceStore.
func (p *Provenance) Lookup(_ context.Context, key domain.ProvenanceKey, hashes []domain.ValueHash, now time.Time) (domain.ProvenanceView, error) {
	if p.LookupErr != nil {
		return domain.ProvenanceView{}, p.LookupErr
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	v := domain.ProvenanceView{Labels: map[domain.ValueHash]domain.ProvenanceLabel{}}
	for k, s := range p.m {
		if k.Agent != key.Agent {
			continue
		}
		for i := range s[:3] { // LabelFlagged is not agent-wide
			if s[i].values != nil && now.Before(s[i].expires) {
				v.AgentLive |= domain.ProvenanceLabel(1 << i)
			}
		}
	}
	s := p.m[key]
	if s == nil {
		return v, nil
	}
	for i := range s {
		l := s[i]
		if l.values == nil || !now.Before(l.expires) {
			continue
		}
		bit := domain.ProvenanceLabel(1 << i)
		v.Live |= bit
		if l.saturated {
			v.Saturated |= bit
		}
		l.sources.AddTo(&v, bit, hashes, func(i int) domain.ValueHash { return hashes[i] })
		for _, h := range hashes {
			if _, ok := l.values[h]; ok {
				v.Labels[h] |= bit
			}
		}
	}
	return v, nil
}

// Plans is an in-memory ports.PlanStore with limits and error injection.
type Plans struct {
	// Err, if set, is returned by every call.
	Err error

	mu sync.Mutex
	m  map[[2]string]domain.Plan
}

// Create implements ports.PlanStore.
func (s *Plans) Create(ctx context.Context, p domain.Plan, now time.Time, lim ports.PlanLimits) (domain.Plan, error) {
	return s.put(p, now, lim, false)
}

// Replace implements ports.PlanStore.
func (s *Plans) Replace(ctx context.Context, p domain.Plan, now time.Time, lim ports.PlanLimits) (domain.Plan, error) {
	return s.put(p, now, lim, true)
}

func (s *Plans) put(p domain.Plan, now time.Time, lim ports.PlanLimits, replace bool) (domain.Plan, error) {
	if s.Err != nil {
		return p, s.Err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[[2]string]domain.Plan{}
	}
	k := [2]string{p.Agent, p.Session}
	if old, ok := s.m[k]; ok && old.ActiveAt(now) {
		if !replace {
			return old, ports.ErrExists
		}
		s.m[k] = p
		return p, nil
	}
	live, mine := 0, 0
	for _, q := range s.m {
		if q.ActiveAt(now) {
			live++
			if q.Agent == p.Agent {
				mine++
			}
		}
	}
	if lim.PerAgent > 0 && mine >= lim.PerAgent {
		return p, ports.ErrLimit
	}
	if lim.Max > 0 && live >= lim.Max {
		return p, ports.ErrCapacity
	}
	s.m[k] = p
	return p, nil
}

// Get implements ports.PlanStore.
func (s *Plans) Get(_ context.Context, agent, session string, now time.Time) (domain.Plan, bool, error) {
	if s.Err != nil {
		return domain.Plan{}, false, s.Err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.m[[2]string{agent, session}]
	if !ok || !p.ActiveAt(now) {
		return domain.Plan{}, false, nil
	}
	return p, true, nil
}
