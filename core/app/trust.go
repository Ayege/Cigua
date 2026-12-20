package app

import (
	"context"
	"fmt"
	"strings"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// TrustSkill runs the trust lifecycle for Agent Skills (and MCP servers):
// scan -> trust or revoke -> re-evaluate on demand or when rules change.
// Decisions are keyed by content digest, so any change to a skill needs a new decision.
type TrustSkill struct {
	Scan  *ScanArtifact
	Store ports.TrustStore
	Clock ports.Clock
}

// Evaluate scans the skill and records trusted or revoked.
func (uc *TrustSkill) Evaluate(ctx context.Context, p domain.Profile, name, digest string, t ports.ScanTarget, actor string) (domain.TrustDecision, ScanReport, error) {
	d, _, err := uc.Store.Get(ctx, digest)
	if err != nil {
		return d, ScanReport{}, err
	}
	d.Digest, d.Name = digest, name
	if d.State == domain.TrustTrusted || d.State == domain.TrustRevoked {
		if err := d.Transition(domain.TrustReevaluate, "re-evaluation requested", actor, uc.Clock.Now()); err != nil {
			return d, ScanReport{}, err
		}
	}
	rep, err := uc.Scan.Scan(ctx, p, t)
	if err != nil {
		return d, rep, err
	}
	to, reason := domain.TrustTrusted, "scan passed"
	if !rep.Passed {
		to, reason = domain.TrustRevoked, fmt.Sprintf("scan failed: %d finding(s)", len(rep.Findings))
	} else if len(rep.WaivedIDs) > 0 {
		reason += ", with " + strings.Join(rep.WaivedIDs, ", ") + " taken out by a rule of the profile"
	}
	if err := d.Transition(to, reason, actor, uc.Clock.Now()); err != nil {
		return d, rep, err
	}
	return d, rep, uc.Store.Put(ctx, d)
}

// Revoke marks a digest revoked.
func (uc *TrustSkill) Revoke(ctx context.Context, digest, reason, actor string) (domain.TrustDecision, error) {
	d, _, err := uc.Store.Get(ctx, digest)
	if err != nil {
		return d, err
	}
	d.Digest = digest
	if err := d.Transition(domain.TrustRevoked, reason, actor, uc.Clock.Now()); err != nil {
		return d, err
	}
	return d, uc.Store.Put(ctx, d)
}

// IsTrusted reports whether a digest is currently trusted.
func (uc *TrustSkill) IsTrusted(ctx context.Context, digest string) (bool, error) {
	d, ok, err := uc.Store.Get(ctx, digest)
	return ok && d.State == domain.TrustTrusted, err
}
