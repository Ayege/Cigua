package app

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Credential brokering (Phase 17.1, SEC-06): agents hold no reusable secret.
// The guard asks the broker for a short-lived credential per call and
// injects it into the upstream request; the agent only ever presents its
// SVID.

// MaxCredentialTTL is the longest lifetime the broker hands out (SEC-06).
const MaxCredentialTTL = 15 * time.Minute

// Mint errors. Every one of them denies the call (SEC-01).
var (
	ErrNoGrant         = errors.New("no grant: the agent may not use this audience")
	ErrUnknownAudience = errors.New("no credential source for this audience")
	ErrMintRateLimited = errors.New("credential mint rate limit exceeded for this agent")
	ErrAudienceBinding = errors.New("credential source returned a credential for another audience")
	ErrMintAudit       = errors.New("credential issuance could not be audited")
)

// GrantCheck decides whether an agent may obtain a credential. It returns
// nil to allow. AgentPolicy grants (17.5) plug in here.
type GrantCheck func(ctx context.Context, r ports.MintRequest) error

// MintCredential issues credentials through per-audience sources. It caps
// the lifetime, binds credentials to their audience, caches them per
// (agent, audience, tool, task) until shortly before expiry, rate-limits
// mints per agent and audits every issuance. A missing grant check, an
// unknown audience or a failed audit all deny.
type MintCredential struct {
	// Sources maps an audience to the broker adapter that mints for it.
	Sources map[string]ports.CredentialBroker
	// Grant authorizes requests. Nil denies every request (SEC-01).
	Grant   GrantCheck
	Auditor ports.MintAuditor // required: issuance without audit is refused
	Clock   ports.Clock
	// MaxTTL caps lifetimes (default and ceiling MaxCredentialTTL).
	MaxTTL time.Duration
	// RatePerMinute bounds fresh mints per agent (default 60; cache hits are
	// not counted).
	RatePerMinute int
	// Refresh is how long before expiry a cached credential is replaced
	// (default 1 minute, or a fifth of the lifetime when shorter).
	Refresh time.Duration

	mu    sync.Mutex
	cache map[string]ports.Credential
	mints map[string][]time.Time
}

// Mint returns a credential for r, from the cache when one is still fresh.
func (uc *MintCredential) Mint(ctx context.Context, r ports.MintRequest) (ports.Credential, error) {
	now := uc.Clock.Now()
	if r.Agent == "" || r.Audience == "" {
		return ports.Credential{}, uc.deny(ctx, r, now, errors.New("agent and audience are required"))
	}
	if uc.Grant == nil {
		return ports.Credential{}, uc.deny(ctx, r, now, ErrNoGrant)
	}
	if err := uc.Grant(ctx, r); err != nil {
		return ports.Credential{}, uc.deny(ctx, r, now, fmt.Errorf("%w: %v", ErrNoGrant, err))
	}
	src, ok := uc.Sources[r.Audience]
	if !ok {
		return ports.Credential{}, uc.deny(ctx, r, now, ErrUnknownAudience)
	}
	ttl := uc.ttl(r.TTL)
	key := r.Agent + "\x00" + r.Audience + "\x00" + r.Tool + "\x00" + r.Task

	uc.mu.Lock()
	if c, ok := uc.cache[key]; ok && uc.reusable(c, now, ttl) {
		uc.mu.Unlock()
		if err := uc.audit(ctx, r, now, "credential.issue", c, true); err != nil {
			return ports.Credential{}, err
		}
		return c, nil
	}
	if !uc.allowMint(r.Agent, now) {
		uc.mu.Unlock()
		return ports.Credential{}, uc.deny(ctx, r, now, ErrMintRateLimited)
	}
	uc.mu.Unlock()

	req := r
	req.TTL = ttl
	c, err := src.Mint(ctx, req)
	if err != nil {
		return ports.Credential{}, uc.deny(ctx, r, now, fmt.Errorf("credential source: %w", err))
	}
	if c.Audience == "" {
		c.Audience = r.Audience
	}
	if c.Audience != r.Audience {
		return ports.Credential{}, uc.deny(ctx, r, now, ErrAudienceBinding)
	}
	// The broker never treats a credential as valid past the cap, whatever
	// the source reports (static secrets report no expiry at all).
	if limit := now.Add(ttl); c.ExpiresAt.IsZero() || c.ExpiresAt.After(limit) {
		c.ExpiresAt = limit
	}
	if err := uc.audit(ctx, r, now, "credential.mint", c, false); err != nil {
		return ports.Credential{}, err
	}
	uc.mu.Lock()
	if uc.cache == nil {
		uc.cache = map[string]ports.Credential{}
	}
	uc.cache[key] = c
	uc.evict(now)
	uc.mu.Unlock()
	return c, nil
}

func (uc *MintCredential) ttl(req time.Duration) time.Duration {
	ceiling := uc.MaxTTL
	if ceiling <= 0 || ceiling > MaxCredentialTTL {
		ceiling = MaxCredentialTTL
	}
	if req <= 0 || req > ceiling {
		return ceiling
	}
	return req
}

// reusable reports whether a cached credential may answer a request for
// lifetime ttl. A cache entry is fresh (reused), due for refresh (within the
// refresh window of its expiry: replaced) or expired (evicted). A fresh entry
// that would outlive the requested lifetime is not reused either: a caller
// asking for a short-lived credential never gets a longer-lived one.
func (uc *MintCredential) reusable(c ports.Credential, now time.Time, ttl time.Duration) bool {
	left := c.ExpiresAt.Sub(now)
	return left > uc.refresh(ttl) && left <= ttl
}

func (uc *MintCredential) refresh(ttl time.Duration) time.Duration {
	r := uc.Refresh
	if r <= 0 {
		r = time.Minute
	}
	return min(r, ttl/5)
}

// allowMint applies the per-agent sliding one-minute window (caller holds mu).
func (uc *MintCredential) allowMint(agent string, now time.Time) bool {
	limit := uc.RatePerMinute
	if limit <= 0 {
		limit = 60
	}
	if uc.mints == nil {
		uc.mints = map[string][]time.Time{}
	}
	recent := uc.mints[agent][:0]
	for _, t := range uc.mints[agent] {
		if now.Sub(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	if len(recent) >= limit {
		uc.mints[agent] = recent
		return false
	}
	uc.mints[agent] = append(recent, now)
	return true
}

// evict drops expired cache entries (caller holds mu).
func (uc *MintCredential) evict(now time.Time) {
	for k, c := range uc.cache {
		if !c.ExpiresAt.After(now) {
			delete(uc.cache, k)
		}
	}
}

// audit records an issuance. It never includes the credential value.
func (uc *MintCredential) audit(ctx context.Context, r ports.MintRequest, now time.Time, action string, c ports.Credential, cached bool) error {
	if uc.Auditor == nil {
		return ErrMintAudit
	}
	err := uc.Auditor.Record(ctx, domain.AuditRecord{Time: now, Actor: "cigua-broker", Action: action, Subject: r.Agent,
		Detail: map[string]string{"audience": r.Audience, "tool": r.Tool, "task": r.Task, "credential_id": c.ID,
			"expires_at": c.ExpiresAt.UTC().Format(time.RFC3339), "cached": strconv.FormatBool(cached)}}.Capped())
	if err != nil {
		return fmt.Errorf("%w: %v", ErrMintAudit, err)
	}
	return nil
}

// deny audits a refused request and returns err. A failed audit is reported
// together with the refusal; the request stays refused either way.
func (uc *MintCredential) deny(ctx context.Context, r ports.MintRequest, now time.Time, err error) error {
	if uc.Auditor != nil {
		if aerr := uc.Auditor.Record(ctx, domain.AuditRecord{Time: now, Actor: "cigua-broker", Action: "credential.deny",
			Subject: r.Agent, Detail: map[string]string{"audience": r.Audience, "tool": r.Tool, "task": r.Task, "reason": err.Error()}}.Capped()); aerr != nil {
			return errors.Join(err, fmt.Errorf("%w: %v", ErrMintAudit, aerr))
		}
	}
	return err
}
