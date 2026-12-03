package app

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// PlanRegistry holds the plans agents submit at the start of a task
// (Phase 17.6). The first plan for an (agent, session) wins: a hijacked
// agent cannot widen its own plan mid-task. Only an approver can replace it.
// Plans live in memory per guard replica and expire.
type PlanRegistry struct {
	Clock ports.Clock
	TTL   time.Duration // default 8h
	// MaxPlans bounds memory (default 10000). Expired plans make room; a
	// live plan is never evicted: a registry full of live plans refuses the
	// new one (ErrPlansFull).
	MaxPlans int
	// MaxPlansPerAgent caps the live plans of one agent identity (default
	// 1000), so one agent cannot fill the registry (ErrPlanLimit).
	MaxPlansPerAgent int
	// Decisions records plan submissions (ADR-0029). Optional.
	Decisions *DecisionLog

	mu    sync.Mutex
	plans map[string]domain.Plan
	// order is by submission and so by expiry: every plan gets the same TTL.
	order    []string
	perAgent map[string]int // stored plans per agent
}

// Plan errors.
var (
	ErrPlanExists = errors.New("a plan for this agent and session already exists; only an approver can replace it")
	ErrPlanEmpty  = errors.New("a plan needs an agent, a session and at least one tool")
	ErrPlanLimit  = errors.New("this agent has too many live plans; they expire, or an operator raises the limit")
	ErrPlansFull  = errors.New("the plan registry is full of live plans")
)

func planKey(agent, session string) string { return agent + "\x00" + session }

// positive returns v, or the default d when v is not set.
func positive[T int | time.Duration](v, d T) T {
	if v <= 0 {
		return d
	}
	return v
}

// Submit records a plan. replacedBy is the approver for a replacement, or
// "" for the agent's own first submission.
func (r *PlanRegistry) Submit(p domain.Plan, replacedBy string) (domain.Plan, error) {
	got, err := r.submit(p, replacedBy)
	if err == nil {
		r.Decisions.Record(context.Background(), domain.DecisionEvent{Kind: domain.KindPlanSubmitted, Action: domain.ActionAllow,
			Control: domain.ControlPolicy, Agent: got.Agent, Session: got.Session, Actor: replacedBy, Reasons: got.Tools})
	}
	return got, err
}

func (r *PlanRegistry) submit(p domain.Plan, replacedBy string) (domain.Plan, error) {
	if p.Agent == "" || p.Session == "" || len(p.Tools) == 0 {
		return p, ErrPlanEmpty
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.plans == nil {
		r.plans = map[string]domain.Plan{}
	}
	now := r.Clock.Now()
	r.dropExpired(now)
	k := planKey(p.Agent, p.Session)
	old, exists := r.plans[k]
	if exists && old.ActiveAt(now) && replacedBy == "" {
		return old, ErrPlanExists
	}
	if exists {
		// A replacement is the newest plan: it moves to the end.
		r.order = slices.DeleteFunc(r.order, func(o string) bool { return o == k })
	} else {
		// A live plan is never evicted to make room: refuse the new one.
		if r.perAgent[p.Agent] >= positive(r.MaxPlansPerAgent, 1000) {
			return p, ErrPlanLimit
		}
		if len(r.plans) >= positive(r.MaxPlans, 10000) {
			return p, ErrPlansFull
		}
		if r.perAgent == nil {
			r.perAgent = map[string]int{}
		}
		r.perAgent[p.Agent]++
	}
	ttl := positive(r.TTL, 8*time.Hour)
	p.Submitted, p.ExpiresAt, p.ReplacedBy = now, now.Add(ttl), replacedBy
	r.order = append(r.order, k)
	r.plans[k] = p
	return p, nil
}

// dropExpired removes the expired plans, which are the oldest. The caller
// holds r.mu.
func (r *PlanRegistry) dropExpired(now time.Time) {
	n := 0
	for ; n < len(r.order); n++ {
		k := r.order[n]
		p := r.plans[k]
		if p.ActiveAt(now) {
			break
		}
		if r.perAgent[p.Agent]--; r.perAgent[p.Agent] <= 0 {
			delete(r.perAgent, p.Agent)
		}
		delete(r.plans, k)
	}
	r.order = r.order[n:]
}

// Get returns the live plan for an agent's session.
func (r *PlanRegistry) Get(agent, session string) (domain.Plan, bool) {
	if r == nil || session == "" {
		return domain.Plan{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.plans[planKey(agent, session)]
	if !ok || !p.ActiveAt(r.Clock.Now()) {
		return domain.Plan{}, false
	}
	return p, true
}
