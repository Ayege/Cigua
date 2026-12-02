package app

import (
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
)

// Quarantines is the kill switch (Phase 17.9): every guard blocks all
// traffic of a quarantined identity, requests and in-flight responses alike.
// Entries come from AgentQuarantine resources (hot-reloaded) and from the
// Scan API (immediate, for the 5-second target).
type Quarantines struct {
	Clock ports.Clock

	mu      sync.Mutex
	runtime map[string]domain.Quarantine
	fromCRD func() []domain.Quarantine
}

// ErrQuarantineInvalid rejects an entry without one exact identity.
var ErrQuarantineInvalid = errors.New("a quarantine names one agent identity (no globs) and an approver")

// SetSource sets the function returning CRD-backed entries.
func (q *Quarantines) SetSource(f func() []domain.Quarantine) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.fromCRD = f
}

// Add quarantines an identity at runtime.
func (q *Quarantines) Add(e domain.Quarantine) (domain.Quarantine, error) {
	if e.Agent == "" || strings.ContainsAny(e.Agent, "*?") || e.By == "" {
		return e, ErrQuarantineInvalid
	}
	if e.By == e.Agent {
		return e, errors.New("an agent cannot quarantine or release itself")
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.runtime == nil {
		q.runtime = map[string]domain.Quarantine{}
	}
	e.Since, e.Source = q.Clock.Now(), "api"
	q.runtime[e.Agent] = e
	return e, nil
}

// Lift releases a runtime quarantine. CRD-backed entries are lifted by
// deleting the resource, so the record of who decided stays in Kubernetes.
func (q *Quarantines) Lift(agent string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	_, ok := q.runtime[agent]
	delete(q.runtime, agent)
	return ok
}

// Get reports whether an identity is quarantined now.
func (q *Quarantines) Get(agent string) (domain.Quarantine, bool) {
	if q == nil || agent == "" {
		return domain.Quarantine{}, false
	}
	for _, e := range q.List() {
		if e.Agent == agent {
			return e, true
		}
	}
	return domain.Quarantine{}, false
}

// List returns the live entries, sorted by agent.
func (q *Quarantines) List() []domain.Quarantine {
	if q == nil {
		return nil
	}
	q.mu.Lock()
	src := q.fromCRD
	now := q.Clock.Now()
	var out []domain.Quarantine
	for _, e := range q.runtime {
		if live(e, now) {
			out = append(out, e)
		}
	}
	q.mu.Unlock()
	if src != nil {
		for _, e := range src() {
			if live(e, now) {
				out = append(out, e)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Agent < out[j].Agent })
	return out
}

func live(e domain.Quarantine, now time.Time) bool { return e.Until.IsZero() || now.Before(e.Until) }
