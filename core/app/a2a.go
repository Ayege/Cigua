package app

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// A2ABindings binds A2A contexts and tasks to the agent identity that
// first used them, and finds another identity's use (B209, ADR-0048). A2A
// leaves access control to the server ("Implementations MUST ensure
// appropriate scope limitation based on the authenticated caller's
// authorization boundaries", A2A 1.0.0 §13.1); the guard holds the line
// for servers that do not. The state is behind ports.A2ABindingStore
// (ADR-0040).
type A2ABindings struct {
	Store ports.A2ABindingStore
	Clock ports.Clock
	// TTL is how long a binding lives after its owner's last use (default
	// 24h).
	TTL time.Duration
	// MaxBindings bounds the store (default 100000); MaxPerAgent caps one
	// identity's live bindings (default 10000). A full store refuses a new
	// ref and never evicts a live one.
	MaxBindings, MaxPerAgent int
	// OnError is called with "get" or "bind" when the store fails.
	OnError func(op string)
	// Policy returns the AgentPolicy in effect for an agent identity. The
	// policy of an id's owner may let other identities use its ids
	// (spec.a2a.delegates, ADR-0048 amendment 3). Nil: no delegation.
	Policy func(agent string) (domain.AgentPolicy, bool)
	// Decisions records each exchange that used another identity's ids as
	// its delegate (kind a2a_delegated).
	Decisions *DecisionLog
}

// A2ACaller is who names A2A ids: an agent identity and its session. With
// PerSession (AgentPolicy a2aBinding: session, B236) an id belongs to the
// identity and the session that bound it; otherwise to the identity, from
// any session, and the session is only recorded. An anonymous caller
// (Agent "") owns nothing. Exchange is the request or reply that names the
// ids (its body is not needed), for the decision a delegated use records.
type A2ACaller struct {
	Agent, Session string
	PerSession     bool
	Exchange       domain.Content
}

func (c A2ACaller) owns(b domain.A2ABinding) bool {
	return c.Agent != "" && b.Agent == c.Agent && (!c.PerSession || b.Session == c.Session)
}

// delegatedBy returns the name of the AgentPolicy of b's owner when it lists
// c, another identity, as a delegate. Only the owner's policy counts, so a
// delegate cannot pass the ids on (one hop).
func (uc *A2ABindings) delegatedBy(c A2ACaller, b domain.A2ABinding) (string, bool) {
	if uc.Policy == nil || c.Agent == "" || c.Agent == b.Agent {
		return "", false
	}
	p, ok := uc.Policy(b.Agent)
	if !ok || !domain.AgentMatchesAny(p.A2ADelegates, c.Agent) {
		return "", false
	}
	return p.Name, true
}

// a2aUse is a delegated use: a binding of another identity and the owner's
// policy that lists the caller.
type a2aUse struct {
	binding domain.A2ABinding
	policy  string
}

// A2A binding errors: the guard blocks on each (fail closed).
var (
	ErrA2ABindingStore = errors.New("the A2A binding store failed")
	ErrA2ABindingsFull = errors.New("the A2A binding store is full of live bindings")
	ErrA2ABindingLimit = errors.New("this agent identity holds too many live A2A bindings")
)

func (uc *A2ABindings) failed(op string, err error) error {
	return storeErrors{Full: ErrA2ABindingsFull, Limit: ErrA2ABindingLimit, Failed: ErrA2ABindingStore}.wrap(err, op, uc.OnError)
}

// Check returns the live bindings among refs that c neither owns nor may
// use as a delegate, and binds nothing: a ListTasks reply names tasks the
// caller did not use (B227). An error means the check could not be made:
// the caller fails closed.
func (uc *A2ABindings) Check(ctx context.Context, c A2ACaller, refs []domain.A2ARef) ([]domain.A2ABinding, error) {
	others, _, err := uc.check(ctx, c, refs)
	return others, err
}

func (uc *A2ABindings) check(ctx context.Context, c A2ACaller, refs []domain.A2ARef) (others []domain.A2ABinding, delegated []a2aUse, err error) {
	if uc == nil || uc.Store == nil || len(refs) == 0 {
		return nil, nil, nil
	}
	now := uc.Clock.Now()
	for _, r := range refs {
		b, ok, err := uc.Store.Get(ctx, r, now)
		if err != nil {
			return nil, nil, uc.failed("get", err)
		}
		if ok {
			others, delegated = uc.sort(c, b, others, delegated)
		}
	}
	return others, delegated, nil
}

// sort files b, a live binding: nowhere when c owns it, as a delegated use
// when its owner's policy lists c, else among the others.
func (uc *A2ABindings) sort(c A2ACaller, b domain.A2ABinding, others []domain.A2ABinding, delegated []a2aUse) ([]domain.A2ABinding, []a2aUse) {
	switch policy, ok := uc.delegatedBy(c, b); {
	case c.owns(b):
	case ok:
		delegated = append(delegated, a2aUse{binding: b, policy: policy})
	default:
		others = append(others, b)
	}
	return others, delegated
}

// Claim checks refs for c (Check) and binds the free ones to it. It
// returns the live bindings among refs that c neither owns nor may use as a
// delegate; when there is one, nothing is bound. An id c uses as a delegate
// stays its owner's and is not renewed; the exchange is recorded once per
// owner policy. An anonymous caller, or a PerSession caller without a
// session, binds nothing. An error means the check could not be made: the
// caller fails closed.
func (uc *A2ABindings) Claim(ctx context.Context, c A2ACaller, refs []domain.A2ARef) ([]domain.A2ABinding, error) {
	if uc == nil || uc.Store == nil || len(refs) == 0 {
		return nil, nil
	}
	others, delegated, err := uc.check(ctx, c, refs)
	if err != nil || len(others) > 0 || c.Agent == "" || (c.PerSession && c.Session == "") {
		return others, err
	}
	now := uc.Clock.Now()
	lim := ports.A2ABindingLimits{Max: positive(uc.MaxBindings, 100000), PerAgent: positive(uc.MaxPerAgent, 10000)}
	exp := now.Add(positive(uc.TTL, 24*time.Hour))
	for _, r := range refs {
		if slices.ContainsFunc(delegated, func(u a2aUse) bool { return u.binding.Ref == r }) {
			continue // another identity's: a delegate's use neither takes nor renews it
		}
		// Bind is atomic: an identity that bound the ref since the check
		// above is found here.
		b, err := uc.Store.Bind(ctx, domain.A2ABinding{Ref: r, Agent: c.Agent, Session: c.Session, Created: now, ExpiresAt: exp}, now, lim)
		if err != nil {
			return nil, uc.failed("bind", err)
		}
		others, delegated = uc.sort(c, b, others, delegated)
	}
	if len(others) == 0 {
		uc.recordDelegated(ctx, c, delegated)
	}
	return others, nil
}

// recordDelegated records one a2a_delegated decision per owner policy whose
// delegates let c use another identity's ids in this exchange. The reasons
// name the ids, never their owner.
func (uc *A2ABindings) recordDelegated(ctx context.Context, c A2ACaller, uses []a2aUse) {
	byPolicy := map[string][]string{}
	for _, u := range uses {
		byPolicy[u.policy] = append(byPolicy[u.policy], fmt.Sprintf("A2A %s %q of another agent identity used as a delegate (AgentPolicy %s, a2a.delegates)",
			u.binding.Ref.Kind, domain.CapField(u.binding.Ref.ID), u.policy))
	}
	for _, policy := range slices.Sorted(maps.Keys(byPolicy)) {
		e := inspectionEvent(c.Exchange, domain.Verdict{RequestID: c.Exchange.RequestID, Action: domain.ActionAllow, Control: domain.ControlPolicy, Reasons: byPolicy[policy]})
		e.Kind, e.A2ADelegatedBy = domain.KindA2ADelegated, policy
		uc.Decisions.Record(ctx, e)
	}
}
