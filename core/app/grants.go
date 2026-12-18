package app

import (
	"context"
	"sync"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// GrantLedger tracks task grants (Phase 17.5): grants from AgentPolicies and
// runtime grants an approver created, with their use counts and lifetimes.
// A policy with requireGrant denies any call no live grant covers (SEC-01).
type GrantLedger struct {
	Clock ports.Clock
	IDs   ports.IDGen
	// MaxRuntimeTTL caps runtime grants (default 8h).
	MaxRuntimeTTL time.Duration
	// Store shares runtime grants and use counters across guard replicas
	// (ADR-0027). Nil: process memory (single replica, local guard).
	Store ports.GrantStore
	// Decisions records grant creation and use (ADR-0029). Optional.
	Decisions *DecisionLog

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
	ErrSelfGrant    = domain.Refusal(domain.ErrForbidden, "an agent cannot grant itself")
	ErrGrantInvalid = domain.Refusal(domain.ErrInvalid, "a grant needs an agent, at least one tool rule and a positive ttl")
)

// Create adds a runtime grant. by is the approver; it must not be the agent.
func (l *GrantLedger) Create(g domain.Grant, by string) (domain.Grant, error) {
	g, err := l.create(g, by)
	if err == nil {
		l.Decisions.Record(context.Background(), domain.DecisionEvent{Kind: domain.KindGrantCreated, Action: domain.ActionAllow,
			Control: domain.ControlApproval, Agent: g.Agent, Session: g.Session, GrantID: g.ID, Actor: by})
	}
	return g, err
}

// Validate returns the error Create would refuse g with; nothing is stored,
// so a caller can refuse a grant before it audits it (B129).
func (l *GrantLedger) Validate(g domain.Grant, by string) error {
	if by == "" || by == g.Agent {
		return ErrSelfGrant
	}
	if g.Agent == "" || len(g.Tools) == 0 || g.TTL <= 0 {
		return ErrGrantInvalid
	}
	return nil
}

func (l *GrantLedger) create(g domain.Grant, by string) (domain.Grant, error) {
	if err := l.Validate(g, by); err != nil {
		return g, err
	}
	maxTTL := l.MaxRuntimeTTL
	if maxTTL <= 0 {
		maxTTL = 8 * time.Hour
	}
	if g.TTL > maxTTL {
		g.TTL = maxTTL
	}
	now := l.Clock.Now()
	g.ID, g.GrantedBy, g.ExpiresAt = l.IDs.NewID(), by, now.Add(g.TTL)
	if l.Store != nil {
		ctx, cancel := storeCtx()
		defer cancel()
		return g, l.Store.Create(ctx, g)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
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
	now := l.Clock.Now()
	cands := append([]domain.Grant(nil), pol.Grants...)
	if l.Store != nil {
		return l.findShared(pol, call, cands, now)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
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

// findShared is Find against the shared store. A store error fails closed:
// no grant covers the call.
func (l *GrantLedger) findShared(pol domain.AgentPolicy, call domain.ToolCall, cands []domain.Grant, now time.Time) (domain.Grant, bool) {
	ctx, cancel := storeCtx()
	defer cancel()
	runtime, err := l.Store.List(ctx, now)
	if err != nil {
		return domain.Grant{}, false
	}
	for _, r := range runtime {
		if r.Agent == call.Agent {
			cands = append(cands, r)
		}
	}
	for _, g := range cands {
		if (g.Session != "" && g.Session != call.Session) || !grantCovers(g, call) {
			continue
		}
		calls, first, err := l.Store.Uses(ctx, useOf(g, call))
		if err != nil {
			continue
		}
		lc, lf, err := l.legacyUses(ctx, g, call)
		if err != nil {
			continue
		}
		if lc > 0 && (calls == 0 || lf.Before(first)) {
			first = lf
		}
		calls += lc
		if calls > 0 && ((g.MaxCalls > 0 && calls >= g.MaxCalls) || (g.TTL > 0 && now.Sub(first) > g.TTL)) {
			continue
		}
		return g, true
	}
	return domain.Grant{}, false
}

// Use records one call under a grant. With a shared store the use is an
// atomic claim: false when another replica took the last call first or the
// store failed, and the caller must then block.
func (l *GrantLedger) Use(ctx context.Context, g domain.Grant, call domain.ToolCall) bool {
	ok := l.use(ctx, g, call)
	if ok && l != nil {
		e := callEvent(domain.KindGrantUsed, call, domain.ActionAllow)
		e.GrantID = g.ID
		l.Decisions.Record(ctx, e)
	}
	return ok
}

func (l *GrantLedger) use(ctx context.Context, g domain.Grant, call domain.ToolCall) bool {
	if l == nil {
		return true
	}
	if l.Store != nil {
		sctx, cancel := context.WithTimeout(ctx, storeTimeout)
		defer cancel()
		now, maxCalls := l.Clock.Now(), g.MaxCalls
		lc, lf, err := l.legacyUses(sctx, g, call)
		if err != nil {
			return false
		}
		if lc > 0 {
			if g.TTL > 0 && now.Sub(lf) > g.TTL {
				return false
			}
			// The claim on the new counter leaves room only for what the old
			// one has not spent.
			if maxCalls > 0 {
				if maxCalls -= lc; maxCalls <= 0 {
					return false
				}
			}
		}
		ok, err := l.Store.Use(sctx, useOf(g, call), maxCalls, g.TTL, now)
		return err == nil && ok
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.uses == nil {
		l.uses = map[string]*grantUse{}
	}
	k := l.useKey(g, call)
	now := l.Clock.Now()
	u, ok := l.uses[k]
	if !ok {
		u = &grantUse{first: now}
		l.uses[k] = u
	}
	// Find and Use run under separate locks: concurrent calls can all have
	// found the grant before any used it. Check again under this lock, so the
	// last call cannot be spent twice (SEC-01, as the shared store's claim).
	if (g.MaxCalls > 0 && u.calls >= g.MaxCalls) || (g.TTL > 0 && now.Sub(u.first) > g.TTL) {
		return false
	}
	u.calls++
	return true
}

// storeTimeout bounds shared-store calls on the request path.
const storeTimeout = 2 * time.Second

func storeCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), storeTimeout)
}

// useOf names the counter a call spends (ADR-0044 decision 3): one per
// grant and agent, since the same grant in a policy covers many agents, each
// with its own budget. The session is the grant's own: a grant bound to a
// session counts that session (the only one it covers), and any other grant
// counts every session of the agent, so a new session id never resets
// maxCalls or the TTL since first use (B158).
func useOf(g domain.Grant, call domain.ToolCall) ports.GrantUse {
	return ports.GrantUse{GrantID: g.ID, Agent: call.Agent, Session: g.Session}
}

// legacyUses reads the counter an AgentPolicy grant wrote under its id
// before the namespace was in it (domain.Grant.LegacyID, B478), so a budget
// spent before an upgrade still counts; a grant without one has none. Two
// same-name policies in two namespaces shared that counter, so it counts
// against both. Only the shared store needs it: process memory starts empty
// with the new binary. While old and new replicas run side by side, calls
// racing on the two counters can pass maxCalls by the calls in flight.
func (l *GrantLedger) legacyUses(ctx context.Context, g domain.Grant, call domain.ToolCall) (int, time.Time, error) {
	if g.LegacyID == "" {
		return 0, time.Time{}, nil
	}
	u := useOf(g, call)
	u.GrantID = g.LegacyID
	return l.Store.Uses(ctx, u)
}

// useKey is useOf as a map key of the in-memory ledger.
func (l *GrantLedger) useKey(g domain.Grant, call domain.ToolCall) string {
	u := useOf(g, call)
	return u.GrantID + "\x00" + u.Agent + "\x00" + u.Session
}

func grantCovers(g domain.Grant, call domain.ToolCall) bool {
	for _, r := range g.Tools {
		if domain.GlobMatch(orStar(r.Server), call.Server) && domain.GlobMatch(orStar(r.Tool), call.Tool) {
			return true
		}
	}
	return false
}
