package wiring

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ayege/cigua/adapters/outbound/attest"
	"github.com/ayege/cigua/adapters/outbound/opa"
	"github.com/ayege/cigua/adapters/outbound/store"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// PolicyTrust is how policy directories are verified (ADR-0045). The CLI,
// the guard and the operator build it from the same flags.
type PolicyTrust struct {
	// Keys are PEM files of the trusted ECDSA P-256 public keys
	// (--policy-key; `cigua keygen` writes them). A file may hold several
	// keys, the old and the new one during a rotation.
	Keys []string
	// AllowUnsigned runs a directory without a verified signature
	// (--allow-unsigned-policy). Each one is a coverage gap (CG-POS-027).
	AllowUnsigned bool
}

// Verifier returns the envelope verifier of t; nil when no key is set.
func (t PolicyTrust) Verifier() (attest.EnvelopeVerifier, error) {
	if len(t.Keys) == 0 {
		return nil, nil
	}
	keys := make([]*ecdsa.PublicKey, 0, len(t.Keys))
	for _, p := range t.Keys {
		b, err := os.ReadFile(p) // #nosec G304 G703 -- operator-chosen key file
		if err != nil {
			return nil, fmt.Errorf("policy key: %w", err)
		}
		ks, err := attest.ParsePublicKeys(b)
		if err != nil {
			return nil, fmt.Errorf("policy key %s: %w", p, err)
		}
		keys = append(keys, ks...)
	}
	return attest.KeyVerifier{Keys: keys}, nil
}

// Options returns the load options for dirs under t.
func (t PolicyTrust) Options(dirs []string) (opa.Options, error) {
	v, err := t.Verifier()
	if err != nil {
		return opa.Options{}, err
	}
	return opa.Options{Dirs: dirs, Verifier: v, AllowUnsigned: t.AllowUnsigned}, nil
}

// LoadPolicy loads the embedded bundle and dirs, each checked under t.
func LoadPolicy(dirs []string, t PolicyTrust) (*opa.Decider, error) {
	o, err := t.Options(dirs)
	if err != nil {
		return nil, err
	}
	return opa.Load(o)
}

// PolicyBundleCheck returns the check the operator runs on a ConfigMap
// bundle before it renders it (ADR-0045): the guard's own verification and
// compile under t, and a rollback check against previous, the bundle.dsse
// rendered now (nil when none; ignored when it does not verify). files are
// every key but bundle.dsse; envelope is bundle.dsse, nil when absent. It
// describes the bundle, or says why it is refused.
func PolicyBundleCheck(t PolicyTrust) (func(ctx context.Context, name string, files map[string][]byte, envelope, previous []byte) (string, error), error) {
	o, err := t.Options(nil)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, name string, files map[string][]byte, envelope, previous []byte) (string, error) {
		oo := o
		if previous != nil && o.Verifier != nil {
			if at, err := attest.PolicyEnvelopeSignedAt(ctx, o.Verifier, previous); err == nil {
				oo.Previous = []opa.Bundle{{Dir: name, Signed: true, SignedAt: at}}
			}
		}
		b, err := opa.CheckDir(name, attest.PolicyDir{Name: name, Files: files, Envelope: envelope}, oo)
		if err != nil {
			return "", err
		}
		if !b.Signed {
			return "unsigned (" + b.Unsigned + "; --allow-unsigned-policy)", nil
		}
		return fmt.Sprintf("%d files signed by %s at %s", b.Files, b.Signer, b.SignedAt.UTC().Format(time.RFC3339)), nil
	}, nil
}

// PolicyGaps are the coverage gaps (CG-POS-027, ADR-0018) of the bundles
// in effect: one per directory that runs without a verified signature.
func PolicyGaps(bs []opa.Bundle) []domain.Finding {
	var out []domain.Finding
	for _, b := range bs {
		if !b.Signed {
			out = append(out, app.UnsignedPolicyFinding(b.Dir, b.Unsigned))
		}
	}
	return out
}

// PolicyStatus is the state of the policy directories, for readiness.
type PolicyStatus struct {
	Bundles       []opa.Bundle
	AllowUnsigned bool
	// The last refused reload: the bundles in effect did not change.
	LastReason, LastError string
	LastErrorAt           time.Time
}

// policySlot holds the policy decider in effect; a reload swaps it only
// when the new directories verify and compile.
type policySlot struct {
	opts opa.Options // directories and trust; Previous is set per load
	cur  atomic.Pointer[opa.Decider]

	mu     sync.Mutex // serializes reloads and guards the fields below
	fp     string     // fingerprint of the directories last tried
	status PolicyStatus
	// marks is the newest signed_at loaded for each directory: a bundle
	// signed before it is refused as a rollback. state keeps it across
	// restarts (B232); nil: process memory only.
	marks map[string]time.Time
	state *store.PolicyMarks

	onReject func(reason string)   // metric, optional
	onLoad   func(bs []opa.Bundle) // metric and gap findings, optional
}

var _ ports.PolicyDecider = (*policySlot)(nil)

// Decide implements ports.PolicyDecider with the decider in effect.
func (p *policySlot) Decide(ctx context.Context, rule string, input map[string]any) (domain.Decision, error) {
	return p.cur.Load().Decide(ctx, rule, input)
}

// set puts d in effect.
func (p *policySlot) set(d *opa.Decider) {
	p.cur.Store(d)
	p.status.Bundles = d.Bundles()
	if p.onLoad != nil {
		p.onLoad(p.status.Bundles)
	}
}

// reload loads the directories again when they changed. A directory that
// is refused (unsigned, a signature or digest that does not verify, a
// bundle older than the one in effect) or that does not compile leaves the
// decider in effect, and is reported in the status and the metric. The
// same refused contents are not retried until they change again.
func (p *policySlot) reload() (bool, error) {
	if len(p.opts.Dirs) == 0 {
		return false, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	// The fingerprint is taken before the files are read: a ConfigMap
	// update in between changes it again, so the next reload retries.
	fp, err := dirsFingerprint(p.opts.Dirs)
	if err != nil {
		if p.fp == "" && p.status.LastError == err.Error() {
			return false, nil // reported already
		}
		p.fp = ""
		return false, p.reject(opa.ReasonRead, err)
	}
	if fp == p.fp {
		return false, nil
	}
	p.fp = fp
	d, err := p.load()
	if err != nil {
		reason := "compile"
		var be *opa.BundleError
		if errors.As(err, &be) {
			reason = be.Reason
		}
		return false, p.reject(reason, err)
	}
	p.set(d)
	if err := p.raise(d.Bundles()); err != nil {
		// The bundle verified and is newer: it stays in effect, and the
		// mark in memory still refuses an older one until a restart.
		slog.Warn("could not persist the policy rollback mark", "err", err)
	}
	return true, nil
}

// load loads the directories, refusing any signed before its mark.
func (p *policySlot) load() (*opa.Decider, error) {
	o := p.opts
	o.Previous = make([]opa.Bundle, 0, len(p.marks))
	for dir, at := range p.marks {
		o.Previous = append(o.Previous, opa.Bundle{Dir: dir, Signed: true, SignedAt: at})
	}
	return opa.Load(o)
}

// raise moves each signed directory's mark up to bs and persists the marks
// when they changed and a state file is set.
func (p *policySlot) raise(bs []opa.Bundle) error {
	changed := false
	for _, b := range bs {
		if b.Signed && b.SignedAt.After(p.marks[b.Dir]) {
			p.marks[b.Dir], changed = b.SignedAt.UTC(), true
		}
	}
	if !changed || p.state == nil {
		return nil
	}
	return p.state.Save(p.marks)
}

// reject records a refused reload; p.mu is held.
func (p *policySlot) reject(reason string, err error) error {
	p.status.LastReason, p.status.LastError, p.status.LastErrorAt = reason, err.Error(), time.Now().UTC()
	if p.onReject != nil {
		p.onReject(reason)
	}
	return err
}

// snapshot returns a copy of the status.
func (p *policySlot) snapshot() PolicyStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.status
	s.Bundles = append([]opa.Bundle(nil), s.Bundles...)
	return s
}

// newPolicySlot loads the guard's policy: the embedded bundle and
// o.PolicyDirs, each checked under o.PolicyTrust and against the marks in
// o.PolicyState. A directory that does not verify, or that was signed
// before its mark, stops the start.
func newPolicySlot(o GuardOptions) (*policySlot, error) {
	opts, err := o.PolicyTrust.Options(o.PolicyDirs)
	if err != nil {
		return nil, err
	}
	p := &policySlot{opts: opts, status: PolicyStatus{AllowUnsigned: opts.AllowUnsigned}, marks: map[string]time.Time{}}
	if len(opts.Dirs) > 0 {
		if p.fp, err = dirsFingerprint(opts.Dirs); err != nil {
			return nil, err
		}
		if o.PolicyState != "" {
			p.state = &store.PolicyMarks{Path: o.PolicyState}
			if p.marks, err = p.state.Load(); err != nil {
				return nil, err
			}
		}
	}
	d, err := p.load()
	if err != nil {
		return nil, err
	}
	if err := p.raise(d.Bundles()); err != nil {
		return nil, fmt.Errorf("policy state: %w", err)
	}
	p.cur.Store(d)
	p.status.Bundles = d.Bundles()
	return p, nil
}

// dirsFingerprint hashes the names, sizes and times of every file in dirs.
func dirsFingerprint(dirs []string) (string, error) {
	var out string
	for _, d := range dirs {
		fp, err := fingerprint(d)
		if err != nil {
			return "", err
		}
		out += fp
	}
	return out, nil
}

// ReloadPolicy loads the policy directories again when they changed (the
// operator renders a new signed bundle into the mounted ConfigMap). On any
// error the bundles in effect stay: the error says why, and PolicyStatus,
// the readiness details and cigua_policy_bundle_rejected_total report it.
func (g *Guard) ReloadPolicy() (bool, error) { return g.policy.reload() }

// PolicyStatus returns the policy directories in effect and the last
// refused reload.
func (g *Guard) PolicyStatus() PolicyStatus { return g.policy.snapshot() }

// Readiness is the guard's readiness details (GET /readyz): the policy
// bundles in effect, the last refused reload and the coverage gaps.
func (g *Guard) Readiness() map[string]any {
	st := g.PolicyStatus()
	dirs := []map[string]any{}
	for _, b := range st.Bundles {
		d := map[string]any{"dir": b.Dir, "signed": b.Signed, "files": b.Files}
		if b.Signed {
			d["signer"], d["signed_at"], d["digest"] = b.Signer, b.SignedAt.UTC().Format(time.RFC3339), b.Digest
		} else {
			d["unsigned"] = b.Unsigned
		}
		dirs = append(dirs, d)
	}
	pol := map[string]any{"embedded": true, "directories": dirs, "allow_unsigned": st.AllowUnsigned}
	if st.LastError != "" {
		pol["last_rejected"] = map[string]any{"reason": st.LastReason, "error": st.LastError, "at": st.LastErrorAt.Format(time.RFC3339)}
	}
	gaps := []map[string]any{}
	for _, f := range PolicyGaps(st.Bundles) {
		gaps = append(gaps, map[string]any{"id": string(f.DetectionID), "severity": f.Severity.String(), "message": f.Message})
	}
	return map[string]any{"policy": pol, "coverage_gaps": gaps}
}

// publishGaps sends the coverage gaps of bs as posture findings, so they
// reach the SIEM and the store like any other (ADR-0018). Best effort, in
// the background: a slow sink must not hold a reload.
func publishGaps(pub ports.FindingPublisher, ids ports.IDGen, clock ports.Clock, bs []opa.Bundle) {
	gaps := PolicyGaps(bs)
	if pub == nil || len(gaps) == 0 {
		return
	}
	for i := range gaps {
		gaps[i].ID, gaps[i].Time, gaps[i].Action = ids.NewID(), clock.Now(), domain.ActionFlag
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := pub.Publish(ctx, gaps...); err != nil {
			slog.Warn("could not publish the unsigned-policy coverage gap", "err", err)
		}
	}()
}
