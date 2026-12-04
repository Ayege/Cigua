package fakes

import (
	"context"
	"sync"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Provenance is an in-memory ports.ProvenanceStore with label expiry, an
// optional per-label value bound and error injection. The production store
// is adapters/outbound/flowstore.
type Provenance struct {
	// MaxValues, if set, saturates a label at that many values.
	MaxValues int
	// RecordErr and LookupErr, if set, are returned by every call.
	RecordErr, LookupErr error

	mu sync.Mutex
	m  map[domain.ProvenanceKey]*[3]provLabel
}

type provLabel struct {
	values    map[domain.ValueHash]struct{}
	expires   time.Time
	saturated bool
}

func provIndex(l domain.ProvenanceLabel) int {
	switch l {
	case domain.LabelExplains:
		return 1
	case domain.LabelDefinition:
		return 2
	}
	return 0
}

// Record implements ports.ProvenanceStore.
func (p *Provenance) Record(_ context.Context, key domain.ProvenanceKey, rec domain.ProvenanceRecord, now time.Time, ttl time.Duration) error {
	if p.RecordErr != nil {
		return p.RecordErr
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m = map[domain.ProvenanceKey]*[3]provLabel{}
	}
	s := p.m[key]
	if s == nil {
		s = &[3]provLabel{}
		p.m[key] = s
	}
	l := &s[provIndex(rec.Label)]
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
