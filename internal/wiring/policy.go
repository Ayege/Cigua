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
	// restarts (B232), and with a shared store across pods (B480); nil:
	// process memory only. unsaved says a mark could not be written to
	// state, and is tried again at the next reload.
	marks   map[string]time.Time
	state   ports.PolicyMarkStore
	unsaved bool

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
	if p.unsaved {
		p.saveMarks(p.status.Bundles)
	}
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
	// The newest mark of any pod counts: another pod may have loaded a
	// newer bundle than this one has seen. Marks that cannot be read refuse
	// the reload, and the next one tries again (B480).
	if err := p.refresh(); err != nil {
		p.fp = ""
		return false, p.reject(reasonState, err)
	}
	// A store that holds less than this pod knows (the ConfigMap deleted and
	// created again, an empty bucket) gets this pod's marks back before the
	// new contents are decided, so a pod that starts next refuses what this
	// one refuses.
	p.saveMarks(p.status.Bundles)
	d, err := p.load()
	if err != nil {
		reason := "compile"
		var be *opa.BundleError
		if errors.As(err, &be) {
			reason = be.Reason
		}
		return false, p.reject(reason, err)
	}
	// The raise comes before the bundle is put in effect: the stores answer
	// with the newest mark, which another pod may have raised since refresh.
	p.saveMarks(d.Bundles())
	if err := p.overtaken(d.Bundles()); err != nil {
		return false, p.reject(opa.ReasonRollback, err)
	}
	p.set(d)
	return true, nil
}

// overtaken refuses a bundle of bs signed before its directory's mark: a
// mark another pod raised between refresh and raise, when both loaded at
// once (B480).
func (p *policySlot) overtaken(bs []opa.Bundle) error {
	for _, b := range bs {
		if at := p.marks[b.Dir]; b.Signed && b.SignedAt.Before(at) {
			return &opa.BundleError{Dir: b.Dir, Reason: opa.ReasonRollback, Err: fmt.Errorf("signed at %s, before the bundle another guard loaded for it meanwhile (signed at %s): an older bundle is not loaded",
				b.SignedAt.UTC().Format(time.RFC3339), at.UTC().Format(time.RFC3339))}
		}
	}
	return nil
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

// markTimeout bounds one read or write of the marks.
const markTimeout = 10 * time.Second

// reasonState is the reason of a reload refused because the rollback marks
// could not be read.
const reasonState = "state"

// refresh raises the marks in memory to the newest of those the stores hold:
// the file of this pod, and the shared store when there is one. A mark is
// never lowered, so an older bundle written to the directory, or a store
// that answers with less, changes nothing. An error means a mark could not
// be read (p.mu is held, or the slot is not shared yet).
func (p *policySlot) refresh() error {
	if p.state == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), markTimeout)
	defer cancel()
	got, err := p.state.Marks(ctx, p.opts.Dirs)
	if err != nil {
		return err
	}
	for dir, at := range got {
		if at.After(p.marks[dir]) {
			p.marks[dir] = at.UTC()
		}
	}
	return nil
}

// raise moves each signed directory's mark up to bs, in memory and in the
// stores. An error means a store did not take a mark; the mark in memory is
// raised all the same.
func (p *policySlot) raise(bs []opa.Bundle) error {
	var errs []error
	for _, b := range bs {
		if !b.Signed {
			continue
		}
		if at := b.SignedAt.UTC(); at.After(p.marks[b.Dir]) {
			p.marks[b.Dir] = at
		}
		if p.state == nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), markTimeout)
		got, err := p.state.Raise(ctx, b.Dir, p.marks[b.Dir])
		cancel()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", b.Dir, err))
		} else if got.After(p.marks[b.Dir]) {
			p.marks[b.Dir] = got.UTC()
		}
	}
	p.unsaved = len(errs) > 0
	return errors.Join(errs...)
}

// saveMarks raises the marks to bs after a load that is already in effect.
// A failure leaves the bundle in effect, which verified and is newer: the
// mark in memory still refuses an older one, and the next reload writes the
// mark again.
func (p *policySlot) saveMarks(bs []opa.Bundle) {
	if err := p.raise(bs); err != nil {
		slog.Warn("could not persist the policy rollback mark; it is tried again at the next reload", "err", err)
	}
}

// policyMarkStores is the stores of the rollback marks: the file of this pod
// (-policy-state), and the shared one when the guard has one (B480). Nil:
// the marks live in memory only.
func (o GuardOptions) policyMarkStores() ports.PolicyMarkStore {
	var set policyMarkSet
	if o.PolicyState != "" {
		set = append(set, &store.PolicyMarks{Path: o.PolicyState})
	}
	if o.Shared != nil && o.Shared.PolicyMarks != nil {
		set = append(set, o.Shared.PolicyMarks)
	}
	if o.FlowStores != nil && o.FlowStores.PolicyMarks != nil {
		set = append(set, o.FlowStores.PolicyMarks)
	}
	if len(set) == 0 {
		return nil
	}
	return set
}

// policyMarkSet reads and writes every store it holds: a mark is the latest
// any of them has, and a store that fails fails the whole.
type policyMarkSet []ports.PolicyMarkStore

var _ ports.PolicyMarkStore = policyMarkSet(nil)

// Marks implements ports.PolicyMarkStore.
func (s policyMarkSet) Marks(ctx context.Context, dirs []string) (map[string]time.Time, error) {
	out := map[string]time.Time{}
	for _, st := range s {
		got, err := st.Marks(ctx, dirs)
		if err != nil {
			return nil, err
		}
		for dir, at := range got {
			if at.After(out[dir]) {
				out[dir] = at
			}
		}
	}
	return out, nil
}

// Raise implements ports.PolicyMarkStore. It writes every store, even after
// one fails.
func (s policyMarkSet) Raise(ctx context.Context, dir string, at time.Time) (time.Time, error) {
	var errs []error
	for _, st := range s {
		got, err := st.Raise(ctx, dir, at)
		if err != nil {
			errs = append(errs, err)
		} else if got.After(at) {
			at = got
		}
	}
	return at, errors.Join(errs...)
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
		p.state = o.policyMarkStores()
		if p.state != nil {
			// A mark that cannot be read stops the start: the guard loads no
			// bundle it cannot prove is not a rollback.
			if err := p.refresh(); err != nil {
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
	if err := p.overtaken(d.Bundles()); err != nil {
		return nil, err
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
