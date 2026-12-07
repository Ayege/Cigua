// Package opa implements ports.PolicyDecider with the embedded OPA Go SDK
// evaluating the Rego bundle from policies/ (plus optional user directories).
package opa

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/open-policy-agent/opa/v1/tester"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/policies"
)

// Decider evaluates rules like "cigua/runtime/decision".
type Decider struct {
	compiler *ast.Compiler
	mu       sync.Mutex
	queries  map[string]rego.PreparedEvalQuery
}

// UseCaseRules are the rules the use cases query. New prepares each one, so
// a missing or broken rule fails at load, not on the first request.
var UseCaseRules = []string{app.RuleRuntimeDecision, app.RuleToolCall, app.RuleCIGate, app.RuleAdmission,
	app.RuleRedTeamGate, app.RulePosture, app.RuleBenchGate}

// New loads the embedded bundle and any extra directories of .rego files,
// compiles them once, type-checking every rule annotated with an input
// schema (policies/schemas), and prepares the use-case rules.
func New(extraDirs ...string) (*Decider, error) {
	src, err := loadModules(false, extraDirs...)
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
	d := &Decider{compiler: c, queries: map[string]rego.PreparedEvalQuery{}}
	for _, r := range UseCaseRules {
		if _, err := d.prepared(context.Background(), r); err != nil {
			return nil, err
		}
	}
	return d, nil
}

func loadModules(withTests bool, extraDirs ...string) (map[string]string, error) {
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
	for _, dir := range extraDirs {
		// os.Root confines reads to dir (no symlink escape).
		root, err := os.OpenRoot(dir)
		if err != nil {
			return nil, fmt.Errorf("policy dir %s: %w", dir, err)
		}
		fsys := root.FS()
		err = fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".rego") {
				return err
			}
			if !withTests && strings.HasSuffix(p, "_test.rego") {
				return nil
			}
			b, err := fs.ReadFile(fsys, p)
			if err != nil {
				return err
			}
			mods[filepath.Join(dir, p)] = string(b)
			return nil
		})
		_ = root.Close()
		if err != nil {
			return nil, fmt.Errorf("policy dir %s: %w", dir, err)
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

// Test runs the Rego unit tests of the embedded bundle plus extra directories
// (the engine behind `cigua policy test`).
func Test(ctx context.Context, extraDirs ...string) ([]TestResult, error) {
	src, err := loadModules(true, extraDirs...)
	if err != nil {
		return nil, err
	}
	ss, err := loadSchemas()
	if err != nil {
		return nil, err
	}
	mods, err := parseModules(src)
	if err != nil {
		return nil, err
	}
	ch, err := tester.NewRunner().SetCompiler(newCompiler(ss)).SetModules(mods).RunTests(ctx, nil)
	if err != nil {
		return nil, err
	}
	var out []TestResult
	for r := range ch {
		tr := TestResult{Package: r.Package, Name: r.Name, Pass: r.Pass()}
		if r.Error != nil {
			tr.Error = r.Error.Error()
		} else if r.Fail {
			tr.Error = "test failed"
		}
		out = append(out, tr)
	}
	return out, nil
}
