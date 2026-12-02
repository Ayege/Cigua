package app

import (
	"errors"
	"sync"
	"time"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
)

// PlanRegistry holds the plans agents submit at the start of a task
// (Phase 17.6). The first plan for an (agent, session) wins: a hijacked
// agent cannot widen its own plan mid-task. Only an approver can replace it.
// Plans live in memory per guard replica and expire.
type PlanRegistry struct {
	Clock ports.Clock
	TTL   time.Duration // default 8h
	// MaxPlans bounds memory (default 10000); the oldest plan is evicted.
	MaxPlans int

	mu    sync.Mutex
	plans map[string]domain.Plan
	order []string
}

// Plan errors.
var (
	ErrPlanExists = errors.New("a plan for this agent and session already exists; only an approver can replace it")
	ErrPlanEmpty  = errors.New("a plan needs an agent, a session and at least one tool")
)

func planKey(agent, session string) string { return agent + "\x00" + session }

// Submit records a plan. replacedBy is the approver for a replacement, or
// "" for the agent's own first submission.
func (r *PlanRegistry) Submit(p domain.Plan, replacedBy string) (domain.Plan, error) {
	if p.Agent == "" || p.Session == "" || len(p.Tools) == 0 {
		return p, ErrPlanEmpty
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.plans == nil {
		r.plans = map[string]domain.Plan{}
	}
	now := r.Clock.Now()
	k := planKey(p.Agent, p.Session)
	if old, ok := r.plans[k]; ok && now.Before(old.ExpiresAt) && replacedBy == "" {
		return old, ErrPlanExists
	}
	ttl := r.TTL
	if ttl <= 0 {
		ttl = 8 * time.Hour
	}
	p.Submitted, p.ExpiresAt, p.ReplacedBy = now, now.Add(ttl), replacedBy
	if _, ok := r.plans[k]; !ok {
		r.order = append(r.order, k)
	}
	r.plans[k] = p
	max := r.MaxPlans
	if max <= 0 {
		max = 10000
	}
	for len(r.order) > max {
		delete(r.plans, r.order[0])
		r.order = r.order[1:]
	}
	return p, nil
}

// Get returns the live plan for an agent's session.
func (r *PlanRegistry) Get(agent, session string) (domain.Plan, bool) {
	if r == nil || session == "" {
		return domain.Plan{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.plans[planKey(agent, session)]
	if !ok || !r.Clock.Now().Before(p.ExpiresAt) {
		return domain.Plan{}, false
	}
	return p, true
}
