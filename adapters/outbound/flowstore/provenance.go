// Package flowstore keeps the state of information-flow control (ADR-0016)
// and task plans (Phase 17.6) in process memory, behind ports.ProvenanceStore
// and ports.PlanStore (ADR-0040). State is per replica: run one replica, or
// share it across replicas with flowstore/jetstream (ADR-0041).
package flowstore

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Defaults of a Provenance store.
const (
	DefaultMaxSessions = 10000
	DefaultMaxValues   = 50000   // per session and label
	DefaultMaxTotal    = 2000000 // all values in the store (about 100 MB)
)

// Provenance is an in-memory ports.ProvenanceStore. It is bounded three
// ways: sessions, values per session and label, and values in all. A full
// value set (either bound) keeps what it has and reports the label as
// saturated, which the core treats as tainting every argument; a store full
// of live sessions refuses a new one (ports.ErrCapacity). Live state is never
// evicted to make room.
type Provenance struct {
	MaxSessions, MaxValues, MaxTotal int

	mu       sync.Mutex
	sessions map[domain.ProvenanceKey]*session
	total    int
	// agents holds, per agent, when each label last recorded in any of its
	// sessions expires (ProvenanceView.AgentLive). A session is dropped only
	// once every label of it expired, so the latest expiry is exact. Entries
	// are swept with the sessions; at most one per live session stays.
	agents map[string]*[agentLabels]time.Time
}

var _ ports.ProvenanceStore = (*Provenance)(nil)

// labels is the number of provenance labels a session keeps; the first
// agentLabels of them are also kept agent-wide.
const (
	labels      = 5
	agentLabels = 3
)

type session struct{ labels [labels]*labelSet }

type labelSet struct {
	values    map[domain.ValueHash]struct{}
	expires   time.Time
	saturated bool
	sources   domain.SourceList[domain.ValueHash]
}

func (s *session) live(now time.Time) bool {
	for _, l := range s.labels {
		if l != nil && now.Before(l.expires) {
			return true
		}
	}
	return false
}

func labelIndex(l domain.ProvenanceLabel) (int, error) {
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
	return 0, fmt.Errorf("flowstore: unknown provenance label %d", l)
}

func positive(v, d int) int {
	if v <= 0 {
		return d
	}
	return v
}

// Record implements ports.ProvenanceStore.
func (p *Provenance) Record(_ context.Context, key domain.ProvenanceKey, rec domain.ProvenanceRecord, now time.Time, ttl time.Duration) error {
	idx, err := labelIndex(rec.Label)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sessions == nil {
		p.sessions = map[domain.ProvenanceKey]*session{}
	}
	s := p.sessions[key]
	if s != nil && !s.live(now) {
		p.drop(key, s)
		s = nil
	}
	if s == nil {
		if len(p.sessions) >= positive(p.MaxSessions, DefaultMaxSessions) {
			p.sweep(now)
			if len(p.sessions) >= positive(p.MaxSessions, DefaultMaxSessions) {
				return ports.ErrCapacity
			}
		}
		s = &session{}
		p.sessions[key] = s
	}
	l := s.labels[idx]
	if l == nil || !now.Before(l.expires) {
		if l != nil {
			p.total -= len(l.values)
		}
		l = &labelSet{values: map[domain.ValueHash]struct{}{}}
		s.labels[idx] = l
	}
	l.expires = now.Add(ttl)
	if idx < agentLabels {
		p.renewAgent(key.Agent, idx, l.expires, now)
	}
	maxV, maxT := positive(p.MaxValues, DefaultMaxValues), positive(p.MaxTotal, DefaultMaxTotal)
	swept := false
	for _, h := range rec.Values {
		if _, ok := l.values[h]; ok {
			continue
		}
		if p.total >= maxT && !swept {
			p.sweep(now) // expired sessions release their values first (this one is live)
			swept = true
		}
		if len(l.values) >= maxV || p.total >= maxT {
			l.saturated = true
			break
		}
		l.values[h] = struct{}{}
		p.total++
	}
	tracked := func(h domain.ValueHash) bool { _, ok := l.values[h]; return ok }
	for _, s := range rec.Sources {
		l.sources.Add(s.Source, s.Values, tracked)
	}
	return nil
}

// Lookup implements ports.ProvenanceStore.
func (p *Provenance) Lookup(_ context.Context, key domain.ProvenanceKey, hashes []domain.ValueHash, now time.Time) (domain.ProvenanceView, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	v := domain.ProvenanceView{Labels: map[domain.ValueHash]domain.ProvenanceLabel{}}
	if ag := p.agents[key.Agent]; ag != nil {
		for i, exp := range ag {
			if now.Before(exp) {
				v.AgentLive |= domain.ProvenanceLabel(1 << i)
			}
		}
	}
	s := p.sessions[key]
	if s == nil {
		return v, nil
	}
	for i, l := range s.labels {
		if l == nil || !now.Before(l.expires) {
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
		l.sources.AddTo(&v, bit, hashes, func(i int) domain.ValueHash { return hashes[i] })
	}
	return v, nil
}

// drop removes a session; the caller holds p.mu.
func (p *Provenance) drop(key domain.ProvenanceKey, s *session) {
	for _, l := range s.labels {
		if l != nil {
			p.total -= len(l.values)
		}
	}
	delete(p.sessions, key)
}

// sweep drops expired sessions; the caller holds p.mu.
func (p *Provenance) sweep(now time.Time) {
	for k, s := range p.sessions {
		if !s.live(now) {
			p.drop(k, s)
		}
	}
	p.sweepAgents(now)
}

// renewAgent extends the agent-wide expiry of label idx; the caller holds
// p.mu and has just recorded the label in a session of agent.
func (p *Provenance) renewAgent(agent string, idx int, expires, now time.Time) {
	if p.agents == nil {
		p.agents = map[string]*[agentLabels]time.Time{}
	}
	ag := p.agents[agent]
	if ag == nil {
		if len(p.agents) >= positive(p.MaxSessions, DefaultMaxSessions) {
			p.sweepAgents(now) // live agents never outnumber live sessions
		}
		ag = &[agentLabels]time.Time{}
		p.agents[agent] = ag
	}
	if expires.After(ag[idx]) {
		ag[idx] = expires
	}
}

// sweepAgents drops agents with no live label; the caller holds p.mu.
func (p *Provenance) sweepAgents(now time.Time) {
	for a, ag := range p.agents {
		live := false
		for _, exp := range ag {
			live = live || now.Before(exp)
		}
		if !live {
			delete(p.agents, a)
		}
	}
}
