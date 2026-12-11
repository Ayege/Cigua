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

// A2A binding errors: the guard blocks on each (fail closed).
var (
	ErrA2ABindingStore = errors.New("the A2A binding store failed")
	ErrA2ABindingsFull = errors.New("the A2A binding store is full of live bindings")
	ErrA2ABindingLimit = errors.New("this agent identity holds too many live A2A bindings")
)

func (uc *A2ABindings) failed(op string, err error) error {
	return storeErrors{Full: ErrA2ABindingsFull, Limit: ErrA2ABindingLimit, Failed: ErrA2ABindingStore}.wrap(err, op, uc.OnError)
}

// Check returns the live bindings of identities other than agent among
// refs, and binds nothing: a ListTasks reply names tasks the caller did not
// use (B227). Every bound ref is another identity's for an anonymous caller
// (agent ""). An error means the check could not be made: the caller fails
// closed.
func (uc *A2ABindings) Check(ctx context.Context, agent string, refs []domain.A2ARef) ([]domain.A2ABinding, error) {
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
		if ok && b.Agent != agent {
			others = append(others, b)
		}
	}
	return others, nil
}

// Claim checks refs for agent and binds the free ones to it (with session,
// recorded only). It returns the live bindings of other identities among
// refs; when there is one, nothing is bound. An anonymous caller (agent
// "") binds nothing, and every bound ref is another identity's. An error
// means the check could not be made: the caller fails closed.
func (uc *A2ABindings) Claim(ctx context.Context, agent, session string, refs []domain.A2ARef) ([]domain.A2ABinding, error) {
	others, err := uc.Check(ctx, agent, refs)
	if err != nil || len(others) > 0 || agent == "" || uc == nil || uc.Store == nil {
		return others, err
	}
	now := uc.Clock.Now()
	lim := ports.A2ABindingLimits{Max: positive(uc.MaxBindings, 100000), PerAgent: positive(uc.MaxPerAgent, 10000)}
	exp := now.Add(positive(uc.TTL, 24*time.Hour))
	for _, r := range refs {
		// Bind is atomic: an identity that bound the ref since the check
		// above is found here.
		b, err := uc.Store.Bind(ctx, domain.A2ABinding{Ref: r, Agent: agent, Session: session, Created: now, ExpiresAt: exp}, now, lim)
		if err != nil {
			return nil, uc.failed("bind", err)
		}
		if b.Agent != agent {
			others = append(others, b)
		}
	}
	return others, nil
}
