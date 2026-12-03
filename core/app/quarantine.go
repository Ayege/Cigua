package app

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Quarantines is the kill switch (Phase 17.9): every guard blocks all
// traffic of a quarantined identity, requests and in-flight responses alike.
// Entries come from AgentQuarantine resources (hot-reloaded) and from the
// Scan API (immediate, for the 5-second target).
type Quarantines struct {
	Clock ports.Clock
	// Store shares runtime quarantines across guard replicas (ADR-0027), so
	// one Scan API call stops the agent at every guard. Nil: process memory.
	Store ports.QuarantineStore
	// Decisions records quarantines and releases (ADR-0029). Optional.
	Decisions *DecisionLog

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
	got, err := q.add(e)
	if err == nil {
		q.Decisions.Record(context.Background(), domain.DecisionEvent{Kind: domain.KindQuarantined, Action: domain.ActionBlock,
			Control: domain.ControlPolicy, Agent: got.Agent, Actor: got.By, Reasons: []string{got.Reason}})
	}
	return got, err
}

func (q *Quarantines) add(e domain.Quarantine) (domain.Quarantine, error) {
	if e.Agent == "" || strings.ContainsAny(e.Agent, "*?") || e.By == "" {
		return e, ErrQuarantineInvalid
	}
	if e.By == e.Agent {
		return e, errors.New("an agent cannot quarantine or release itself")
	}
	e.Since, e.Source = q.Clock.Now(), "api"
	if q.Store != nil {
		ctx, cancel := storeCtx()
		defer cancel()
		return e, q.Store.Put(ctx, e)
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.runtime == nil {
		q.runtime = map[string]domain.Quarantine{}
	}
	q.runtime[e.Agent] = e
	return e, nil
}

// Lift releases a runtime quarantine. CRD-backed entries are lifted by
// deleting the resource, so the record of who decided stays in Kubernetes.
func (q *Quarantines) Lift(agent string) bool {
	ok := q.lift(agent)
	if ok {
		q.Decisions.Record(context.Background(), domain.DecisionEvent{Kind: domain.KindReleased, Action: domain.ActionAllow, Control: domain.ControlPolicy, Agent: agent})
	}
	return ok
}

func (q *Quarantines) lift(agent string) bool {
	if q.Store != nil {
		ctx, cancel := storeCtx()
		defer cancel()
		ok, err := q.Store.Delete(ctx, agent)
		return err == nil && ok
	}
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
	var out, expired []domain.Quarantine
	for agent, e := range q.runtime {
		if live(e, now) {
			out = append(out, e)
			continue
		}
		// quarantined -> released by expiry: drop the entry and record the
		// release, as Lift does for a manual one.
		delete(q.runtime, agent)
		expired = append(expired, e)
	}
	store := q.Store
	q.mu.Unlock()
	for _, e := range expired {
		q.Decisions.Record(context.Background(), domain.DecisionEvent{Kind: domain.KindReleased, Action: domain.ActionAllow,
			Control: domain.ControlPolicy, Agent: e.Agent, Reasons: []string{"quarantine expired at " + e.Until.UTC().Format(time.RFC3339)}})
	}
	seen := map[string]bool{}
	for _, e := range out {
		seen[e.Agent] = true
	}
	add := func(es []domain.Quarantine) {
		for _, e := range es {
			if live(e, now) && !seen[e.Agent] {
				seen[e.Agent] = true
				out = append(out, e)
			}
		}
	}
	if store != nil {
		ctx, cancel := storeCtx()
		es, err := store.List(ctx)
		cancel()
		if err == nil {
			add(es)
		}
	}
	if src != nil {
		add(src())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Agent < out[j].Agent })
	return out
}

func live(e domain.Quarantine, now time.Time) bool { return e.Until.IsZero() || now.Before(e.Until) }
