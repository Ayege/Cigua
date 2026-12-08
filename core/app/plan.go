package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// PlanRegistry holds the plans agents submit at the start of a task
// (Phase 17.6). The first plan for an (agent, session) wins: a hijacked
// agent cannot widen its own plan mid-task. Only an approver can replace it.
// Plans expire; they are kept behind ports.PlanStore (ADR-0040).
type PlanRegistry struct {
	Store ports.PlanStore
	Clock ports.Clock
	TTL   time.Duration // default DefaultPlanTTL
	// MaxPlans bounds the store (default DefaultMaxPlans). Expired plans
	// make room; a live plan is never evicted: a store full of live plans
	// refuses the new one (ErrPlansFull).
	MaxPlans int
	// MaxPlansPerAgent caps the live plans of one agent identity (default
	// DefaultMaxPlansPerAgent), so one agent cannot fill the store
	// (ErrPlanLimit).
	MaxPlansPerAgent int
	// Decisions records plan submissions (ADR-0029). Optional.
	Decisions *DecisionLog
	// OnError is called with "submit" or "get" when the store fails.
	OnError func(op string)
}

// Plan registry defaults (cigua-guard -plan-ttl, -plan-max and
// -plan-max-per-agent).
const (
	DefaultPlanTTL          = 8 * time.Hour
	DefaultMaxPlans         = 10000
	DefaultMaxPlansPerAgent = 1000
)

// Plan errors.
var (
	ErrPlanExists = domain.Refusal(domain.ErrConflict, "a plan for this agent and session already exists; only an approver can replace it")
	ErrPlanEmpty  = domain.Refusal(domain.ErrInvalid, "a plan needs an agent, a session and at least one tool")
	ErrPlanLimit  = errors.New("this agent has too many live plans; they expire, or an operator raises the limit")
	ErrPlansFull  = errors.New("the plan store is full of live plans")
	ErrPlanStore  = errors.New("the plan store failed")
)

// positive returns v, or the default d when v is not set.
func positive[T int | time.Duration](v, d T) T {
	if v <= 0 {
		return d
	}
	return v
}

func (r *PlanRegistry) failed(op string) {
	if r.OnError != nil {
		r.OnError(op)
	}
}

// Submit records a plan. replacedBy is the approver for a replacement, or
// "" for the agent's own first submission.
func (r *PlanRegistry) Submit(ctx context.Context, p domain.Plan, replacedBy string) (domain.Plan, error) {
	if p.Agent == "" || p.Session == "" || len(p.Tools) == 0 {
		return p, ErrPlanEmpty
	}
	now := r.Clock.Now()
	p.Submitted, p.ExpiresAt, p.ReplacedBy = now, now.Add(positive(r.TTL, DefaultPlanTTL)), replacedBy
	lim := ports.PlanLimits{Max: positive(r.MaxPlans, DefaultMaxPlans), PerAgent: positive(r.MaxPlansPerAgent, DefaultMaxPlansPerAgent)}
	var got domain.Plan
	var err error
	if replacedBy == "" {
		got, err = r.Store.Create(ctx, p, now, lim)
	} else {
		got, err = r.Store.Replace(ctx, p, now, lim)
	}
	switch {
	case err == nil:
	case errors.Is(err, ports.ErrExists):
		return got, ErrPlanExists
	default:
		return p, storeErrors{Full: ErrPlansFull, Limit: ErrPlanLimit, Failed: ErrPlanStore}.wrap(err, "submit", r.OnError)
	}
	r.Decisions.Record(ctx, domain.DecisionEvent{Kind: domain.KindPlanSubmitted, Action: domain.ActionAllow,
		Control: domain.ControlPolicy, Agent: got.Agent, Session: got.Session, Actor: replacedBy, Reasons: got.Tools})
	return got, nil
}

// Get returns the live plan for an agent's session. A store error is
// returned: the caller fails closed (an empty plan).
func (r *PlanRegistry) Get(ctx context.Context, agent, session string) (domain.Plan, bool, error) {
	if r == nil || r.Store == nil || session == "" {
		return domain.Plan{}, false, nil
	}
	p, ok, err := r.Store.Get(ctx, agent, session, r.Clock.Now())
	if err != nil {
		r.failed("get")
		return domain.Plan{}, false, fmt.Errorf("%w: %v", ErrPlanStore, err)
	}
	return p, ok, nil
}
