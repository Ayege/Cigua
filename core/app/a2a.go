package app

import (
	"context"
	"errors"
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
}

// A2ACaller is who names A2A ids: an agent identity and its session. With
// PerSession (AgentPolicy a2aBinding: session, B236) an id belongs to the
// identity and the session that bound it; otherwise to the identity, from
// any session, and the session is only recorded. An anonymous caller
// (Agent "") owns nothing.
type A2ACaller struct {
	Agent, Session string
	PerSession     bool
}

func (c A2ACaller) owns(b domain.A2ABinding) bool {
	return c.Agent != "" && b.Agent == c.Agent && (!c.PerSession || b.Session == c.Session)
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

// Check returns the live bindings among refs that c does not own, and binds
// nothing: a ListTasks reply names tasks the caller did not use (B227). An
// error means the check could not be made: the caller fails closed.
func (uc *A2ABindings) Check(ctx context.Context, c A2ACaller, refs []domain.A2ARef) ([]domain.A2ABinding, error) {
	if uc == nil || uc.Store == nil || len(refs) == 0 {
		return nil, nil
	}
	now := uc.Clock.Now()
	var others []domain.A2ABinding
	for _, r := range refs {
		b, ok, err := uc.Store.Get(ctx, r, now)
		if err != nil {
			return nil, uc.failed("get", err)
		}
		if ok && !c.owns(b) {
			others = append(others, b)
		}
	}
	return others, nil
}

// Claim checks refs for c (Check) and binds the free ones to it. It
// returns the live bindings among refs that c does not own; when there is
// one, nothing is bound. An anonymous caller, or a PerSession caller
// without a session, binds nothing. An error means the check could not be
// made: the caller fails closed.
func (uc *A2ABindings) Claim(ctx context.Context, c A2ACaller, refs []domain.A2ARef) ([]domain.A2ABinding, error) {
	if uc == nil || uc.Store == nil || len(refs) == 0 {
		return nil, nil
	}
	others, err := uc.Check(ctx, c, refs)
	if err != nil || len(others) > 0 || c.Agent == "" || (c.PerSession && c.Session == "") {
		return others, err
	}
	now := uc.Clock.Now()
	lim := ports.A2ABindingLimits{Max: positive(uc.MaxBindings, 100000), PerAgent: positive(uc.MaxPerAgent, 10000)}
	exp := now.Add(positive(uc.TTL, 24*time.Hour))
	for _, r := range refs {
		// Bind is atomic: an identity that bound the ref since the check
		// above is found here.
		b, err := uc.Store.Bind(ctx, domain.A2ABinding{Ref: r, Agent: c.Agent, Session: c.Session, Created: now, ExpiresAt: exp}, now, lim)
		if err != nil {
			return nil, uc.failed("bind", err)
		}
		if !c.owns(b) {
			others = append(others, b)
		}
	}
	return others, nil
}
