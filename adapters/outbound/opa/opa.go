// Package opa implements ports.PolicyDecider with the embedded OPA Go SDK
// evaluating the Rego bundle from policies/ (plus optional user directories,
// each verified against its signed manifest before it compiles, ADR-0045).
package opa

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/cover"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/tester"

	"github.com/ayege/cigua/adapters/outbound/attest"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/policies"
)

// Decider evaluates rules like "cigua/runtime/decision".
type Decider struct {
	compiler *ast.Compiler
	mu       sync.Mutex
	queries  map[string]rego.PreparedEvalQuery
	bundles  []Bundle
}

// UseCaseRules are the rules the use cases query. New prepares each one, so
// a missing or broken rule fails at load, not on the first request.
var UseCaseRules = []string{app.RuleRuntimeDecision, app.RuleToolCall, app.RuleCIGate, app.RuleAdmission,
	app.RuleRedTeamGate, app.RulePosture, app.RuleBenchGate}

// New loads the embedded bundle only. It is signed with the binary, so it
// needs no key and no flag (ADR-0045).
func New() (*Decider, error) { return Load(Options{}) }

// Options configure Load.
type Options struct {
	// Dirs are policy directories loaded next to the embedded bundle.
	Dirs []string
	// Verifier checks each directory's bundle.dsse (ADR-0045). Nil: no
	// directory verifies, and each one needs AllowUnsigned.
	Verifier attest.EnvelopeVerifier
	// AllowUnsigned loads a directory that has no bundle.dsse, or that
	// cannot be checked because no Verifier is configured
	// (--allow-unsigned-policy). With a Verifier, an envelope that does not
	// verify still stops the load. Each such directory is reported in
	// Bundles as a coverage gap.
	AllowUnsigned bool
	// Previous are the newest signed bundles loaded before (the bundles in
	// effect, or the guard's persisted marks, B232): a directory signed
	// before its previous bundle is refused as a rollback.
	Previous []Bundle
}

// Bundle describes one policy directory in effect.
type Bundle struct {
	Dir      string
	Signed   bool // the envelope verified and the files match it
	Signer   string
	SignedAt time.Time
	Digest   string // sha256:<hex> manifest digest
	Files    int
	// Unsigned says why the directory runs without a verified signature
	// (AllowUnsigned); empty when Signed.
	Unsigned string
}

// Reasons a policy directory is refused (BundleError.Reason), also the
// label of the guard's rejection metric.
const (
	ReasonRead      = "read"
	ReasonUnsigned  = "unsigned"
	ReasonSignature = "signature"
	ReasonContents  = "contents"
	ReasonRollback  = "rollback"
)

// BundleError is a policy directory that was refused.
type BundleError struct {
	Dir, Reason string
	Err         error
}

func (e *BundleError) Error() string { return "policy dir " + e.Dir + ": " + e.Err.Error() }
func (e *BundleError) Unwrap() error { return e.Err }

// Load loads the embedded bundle and the policy directories of o. Each
// directory is read once into memory and verified against its bundle.dsse
// before anything is compiled, so the bytes compiled are the bytes checked.
// It compiles once, type-checking every rule annotated with an input schema
// (policies/schemas), and prepares the use-case rules.
func Load(o Options) (*Decider, error) {
	var dirs []policyDir
	var bundles []Bundle
	for _, dir := range o.Dirs {
		pd, err := attest.ReadPolicyDir(dir)
		if err != nil {
			return nil, &BundleError{Dir: dir, Reason: ReasonRead, Err: err}
		}
		b, err := check(dir, pd, o)
		if err != nil {
			return nil, err
		}
		dirs, bundles = append(dirs, policyDir{dir, pd.Files}), append(bundles, b)
	}
	return build(dirs, bundles)
}

// CheckDir checks a policy directory already read into memory as Load
// would (signature, files, rollback against o.Previous) and compiles it
// with the embedded bundle. The operator runs it on a ConfigMap bundle
// before it renders it, so a guard never mounts one it would refuse. name
// stands in for the directory path in Bundle, errors and o.Previous.
func CheckDir(name string, pd attest.PolicyDir, o Options) (Bundle, error) {
	b, err := check(name, pd, o)
	if err != nil {
		return Bundle{}, err
	}
	if _, err := build([]policyDir{{name, pd.Files}}, []Bundle{b}); err != nil {
		return Bundle{}, err
	}
	return b, nil
}

// build compiles the embedded bundle and the checked directories and
// prepares the use-case rules.
func build(dirs []policyDir, bundles []Bundle) (*Decider, error) {
	src, err := loadModules(false, dirs)
	if err != nil {
		return nil, err
	}
	ss, err := loadSchemas()
	if err != nil {
		return nil, err
	}
	c, _, err := compileModules(src, ss)
	if err != nil {
		return nil, fmt.Errorf("compile policies: %w", err)
	}
	d := &Decider{compiler: c, queries: map[string]rego.PreparedEvalQuery{}, bundles: bundles}
	for _, r := range UseCaseRules {
		if _, err := d.prepared(context.Background(), r); err != nil {
			return nil, err
		}
	}
	return d, nil
}

// Bundles returns the policy directories in effect, in load order.
func (d *Decider) Bundles() []Bundle { return append([]Bundle(nil), d.bundles...) }

// check verifies one directory read into memory against o.
func check(dir string, pd attest.PolicyDir, o Options) (Bundle, error) {
	b := Bundle{Dir: dir, Files: len(pd.Files)}
	refuse := func(reason string, err error) (Bundle, error) {
		return Bundle{}, &BundleError{Dir: dir, Reason: reason, Err: err}
	}
	switch {
	case pd.Envelope == nil && o.AllowUnsigned:
		b.Unsigned = "no " + attest.PolicyEnvelopeFile
		return b, nil
	case pd.Envelope == nil:
		return refuse(ReasonUnsigned, fmt.Errorf("not signed: no %s; sign it with `cigua policy sign` or pass --allow-unsigned-policy", attest.PolicyEnvelopeFile))
	case o.Verifier == nil && o.AllowUnsigned:
		b.Unsigned = "no trusted key or identity configured to check its " + attest.PolicyEnvelopeFile
		return b, nil
	case o.Verifier == nil:
		return refuse(ReasonUnsigned, errors.New("no trusted key or identity configured to check its "+attest.PolicyEnvelopeFile+" (--policy-key); or pass --allow-unsigned-policy"))
	}
	m, err := attest.VerifyPolicyDir(context.Background(), pd, o.Verifier)
	switch {
	case errors.Is(err, attest.ErrPolicyContents):
		return refuse(ReasonContents, err)
	case err != nil:
		return refuse(ReasonSignature, err)
	}
	for _, p := range o.Previous {
		if p.Dir == dir && p.Signed && m.SignedAt.Before(p.SignedAt) {
			return refuse(ReasonRollback, fmt.Errorf("signed at %s, before the newest bundle loaded for it (signed at %s): an older bundle is not loaded",
				m.SignedAt.UTC().Format(time.RFC3339), p.SignedAt.UTC().Format(time.RFC3339)))
		}
	}
	b.Signed, b.Signer, b.SignedAt, b.Digest = true, m.Signer, m.SignedAt, m.Digest
	return b, nil
}

// policyDir is a directory's files as read and checked.
type policyDir struct {
	dir   string
	files map[string][]byte
}

func loadModules(withTests bool, dirs []policyDir) (map[string]string, error) {
	mods := map[string]string{}
	err := fs.WalkDir(policies.Bundle, "rego", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".rego") {
			return err
		}
		if strings.HasPrefix(p, "rego/custom/") {
			return nil // examples, opt-in via --policy-dir
		}
		if !withTests && strings.HasSuffix(p, "_test.rego") {
			return nil
		}
		b, err := policies.Bundle.ReadFile(p)
		if err != nil {
			return err
		}
		mods["embedded/"+p] = string(b)
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, pd := range dirs {
		for p, b := range pd.files {
			if !strings.HasSuffix(p, ".rego") || !withTests && strings.HasSuffix(p, "_test.rego") {
				continue
			}
			mods[filepath.Join(pd.dir, filepath.FromSlash(p))] = string(b)
		}
	}
	return mods, nil
}

func (d *Decider) prepared(ctx context.Context, rule string) (rego.PreparedEvalQuery, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if q, ok := d.queries[rule]; ok {
		return q, nil
	}
	q, err := rego.New(rego.Query("data."+strings.ReplaceAll(rule, "/", ".")), rego.Compiler(d.compiler)).PrepareForEval(ctx)
	if err != nil {
		return q, fmt.Errorf("prepare %s: %w", rule, err)
	}
	d.queries[rule] = q
	return q, nil
}

// Decide implements ports.PolicyDecider.
func (d *Decider) Decide(ctx context.Context, rule string, input map[string]any) (domain.Decision, error) {
	q, err := d.prepared(ctx, rule)
	if err != nil {
		return domain.Decision{}, err
	}
	rs, err := q.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return domain.Decision{}, fmt.Errorf("eval %s: %w", rule, err)
	}
	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return domain.Decision{}, fmt.Errorf("rule %s is undefined for this input", rule)
	}
	out, ok := rs[0].Expressions[0].Value.(map[string]any)
	if !ok {
		return domain.Decision{}, fmt.Errorf("rule %s returned %T, want object", rule, rs[0].Expressions[0].Value)
	}
	dec := domain.Decision{Extra: out, ID: newID()}
	if rs, ok := out["reasons"].([]any); ok {
		for _, r := range rs {
			if s, ok := r.(string); ok {
				dec.Reasons = append(dec.Reasons, s)
			}
		}
	}
	a, err := outputAction(rule, out)
	if err != nil {
		// B173: an output without a known action is a broken rule. It must
		// not read as the zero Action (allow): it blocks, and says which
		// rule broke, whatever "allowed" says.
		dec.Action, dec.Allowed = domain.ActionBlock, false
		dec.Reasons = append([]string{err.Error() + "; blocked (fail closed)"}, dec.Reasons...)
		return dec, nil
	}
	dec.Action = a
	if b, ok := out["allowed"].(bool); ok {
		dec.Allowed = b
	} else {
		dec.Allowed = dec.Action != domain.ActionBlock
	}
	return dec, nil
}

// outputAction reads the required "action" of a rule output: a string that
// names one of the known actions (case ignored).
func outputAction(rule string, out map[string]any) (domain.Action, error) {
	pkg := rule
	if i := strings.LastIndexByte(rule, '/'); i >= 0 {
		pkg = rule[:i]
	}
	where := fmt.Sprintf("rule %s (package %s)", rule, strings.ReplaceAll(pkg, "/", "."))
	v, ok := out["action"]
	if !ok {
		return domain.ActionBlock, fmt.Errorf("%s returned no %q", where, "action")
	}
	s, ok := v.(string)
	if !ok {
		return domain.ActionBlock, fmt.Errorf("%s returned an %q that is not a string", where, "action")
	}
	a, err := domain.ParseAction(s)
	if err != nil {
		return domain.ActionBlock, fmt.Errorf("%s returned %w", where, err)
	}
	return a, nil
}

func newID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "dec-" + hex.EncodeToString(b[:])
}

// TestResult is one Rego unit-test outcome.
type TestResult struct {
	Package, Name string
	Pass          bool
	Error         string
}

// TestReport is what Test returns: each test's outcome and the coverage the
// tests reach.
type TestReport struct {
	Results  []TestResult
	Coverage Coverage
}

// Coverage counts the policy lines (rule heads and expressions) the tests
// evaluated, as `opa test --coverage` does, but over the policy files only:
// a _test.rego file does not count towards its own coverage.
type Coverage struct {
	Lines
	Files []FileCoverage // by name
}

// FileCoverage is the coverage of one policy file.
type FileCoverage struct {
	File string
	Lines
}

// Lines counts the policy lines the tests evaluated and those they did not.
type Lines struct {
	Covered, NotCovered int
}

// Total is the number of policy lines counted.
func (l Lines) Total() int { return l.Covered + l.NotCovered }

// Percent is the share of the lines covered, as OPA computes it; 0 when
// there are none.
func (l Lines) Percent() float64 {
	if l.Total() == 0 {
		return 0
	}
	return 100 * float64(l.Covered) / float64(l.Total())
}

// Test runs the Rego unit tests of the embedded bundle plus extra directories
// with coverage tracing (the engine behind `cigua policy test`).
func Test(ctx context.Context, extraDirs ...string) (TestReport, error) {
	// Tests decide nothing, so the directories are not verified.
	var dirs []policyDir
	for _, dir := range extraDirs {
		pd, err := attest.ReadPolicyDir(dir)
		if err != nil {
			return TestReport{}, fmt.Errorf("policy dir %s: %w", dir, err)
		}
		dirs = append(dirs, policyDir{dir, pd.Files})
	}
	src, err := loadModules(true, dirs)
	if err != nil {
		return TestReport{}, err
	}
	ss, err := loadSchemas()
	if err != nil {
		return TestReport{}, err
	}
	mods, err := parseModules(src)
	if err != nil {
		return TestReport{}, err
	}
	cov := cover.New()
	ch, err := tester.NewRunner().SetCompiler(newCompiler(ss)).SetModules(mods).
		SetCoverageQueryTracer(cov).RunTests(ctx, nil)
	if err != nil {
		return TestReport{}, err
	}
	var rep TestReport
	for r := range ch {
		tr := TestResult{Package: r.Package, Name: r.Name, Pass: r.Pass()}
		if r.Error != nil {
			tr.Error = r.Error.Error()
		} else if r.Fail {
			tr.Error = "test failed"
		}
		rep.Results = append(rep.Results, tr)
	}
	rep.Coverage = policyCoverage(cov.Report(mods))
	return rep, nil
}

// policyCoverage keeps the policy files of r and totals their lines.
func policyCoverage(r cover.Report) Coverage {
	var c Coverage
	for name, fr := range r.Files {
		if strings.HasSuffix(name, "_test.rego") {
			continue
		}
		c.Files = append(c.Files, FileCoverage{File: name, Lines: Lines{Covered: fr.CoveredLines, NotCovered: fr.NotCoveredLines}})
		c.Covered += fr.CoveredLines
		c.NotCovered += fr.NotCoveredLines
	}
	slices.SortFunc(c.Files, func(a, b FileCoverage) int { return strings.Compare(a.File, b.File) })
	return c
}
