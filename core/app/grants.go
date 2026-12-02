package app

import (
	"errors"
	"sync"
	"time"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
)

// GrantLedger tracks task grants (Phase 17.5): grants from AgentPolicies and
// runtime grants an approver created, with their use counts and lifetimes.
// A policy with requireGrant denies any call no live grant covers (SEC-01).
type GrantLedger struct {
	Clock ports.Clock
	IDs   ports.IDGen
	// MaxRuntimeTTL caps runtime grants (default 8h).
	MaxRuntimeTTL time.Duration

	mu      sync.Mutex
	runtime []domain.Grant
	uses    map[string]*grantUse
}

type grantUse struct {
	calls int
	first time.Time
}

// Grant errors.
var (
	ErrSelfGrant    = errors.New("an agent cannot grant itself")
	ErrGrantInvalid = errors.New("a grant needs an agent, at least one tool rule and a positive ttl")
)

// Create adds a runtime grant. by is the approver; it must not be the agent.
func (l *GrantLedger) Create(g domain.Grant, by string) (domain.Grant, error) {
	if by == "" || by == g.Agent {
		return g, ErrSelfGrant
	}
	if g.Agent == "" || len(g.Tools) == 0 || g.TTL <= 0 {
		return g, ErrGrantInvalid
	}
	maxTTL := l.MaxRuntimeTTL
	if maxTTL <= 0 {
		maxTTL = 8 * time.Hour
	}
	if g.TTL > maxTTL {
		g.TTL = maxTTL
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.Clock.Now()
	g.ID, g.GrantedBy, g.ExpiresAt = l.IDs.NewID(), by, now.Add(g.TTL)
	kept := l.runtime[:0]
	for _, r := range l.runtime {
		if now.Before(r.ExpiresAt) {
			kept = append(kept, r)
		}
	}
	l.runtime = append(kept, g)
	return g, nil
}

// Find returns the live grant that covers a call, without using it.
func (l *GrantLedger) Find(pol domain.AgentPolicy, call domain.ToolCall) (domain.Grant, bool) {
	if l == nil {
		// No ledger: policy grants still apply, without use counts.
		for _, g := range pol.Grants {
			if (g.Session == "" || g.Session == call.Session) && grantCovers(g, call) {
				return g, true
			}
		}
		return domain.Grant{}, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.Clock.Now()
	cands := append([]domain.Grant(nil), pol.Grants...)
	for _, r := range l.runtime {
		if r.Agent == call.Agent && now.Before(r.ExpiresAt) {
			cands = append(cands, r)
		}
	}
	for _, g := range cands {
		if g.Session != "" && g.Session != call.Session {
			continue
		}
		if !grantCovers(g, call) {
			continue
		}
		u := l.uses[l.useKey(g, call)]
		if u != nil {
			if g.MaxCalls > 0 && u.calls >= g.MaxCalls {
				continue
			}
			if g.TTL > 0 && now.Sub(u.first) > g.TTL {
				continue
			}
		}
		return g, true
	}
	return domain.Grant{}, false
}

// Use records one call under a grant.
func (l *GrantLedger) Use(g domain.Grant, call domain.ToolCall) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.uses == nil {
		l.uses = map[string]*grantUse{}
	}
	k := l.useKey(g, call)
	u, ok := l.uses[k]
	if !ok {
		u = &grantUse{first: l.Clock.Now()}
		l.uses[k] = u
	}
	u.calls++
}

// useKey counts policy grants per agent and session: the same grant in a
// policy covers many agents, each with its own budget.
func (l *GrantLedger) useKey(g domain.Grant, call domain.ToolCall) string {
	return g.ID + "\x00" + call.Agent + "\x00" + call.Session
}

func grantCovers(g domain.Grant, call domain.ToolCall) bool {
	for _, r := range g.Tools {
		if domain.GlobMatch(orStar(r.Server), call.Server) && domain.GlobMatch(orStar(r.Tool), call.Tool) {
			return true
		}
	}
	return false
}
