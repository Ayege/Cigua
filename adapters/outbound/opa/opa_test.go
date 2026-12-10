package opa

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

// TestDecideRequiresAction (B173, S-REGO-6): a rule output with no "action",
// or an action that is not one of the known names, is a block whose reason
// names the rule and its package. It never decodes as allow (the zero
// Action), whatever "allowed" says.
func TestDecideRequiresAction(t *testing.T) {
	dir := t.TempDir()
	rules := `package custom.outputs

import rego.v1

missing := {"allowed": true, "reasons": ["looks fine"]}

empty := {"action": "", "allowed": true}

unknown := {"action": "permit", "allowed": true}

number := {"action": 0, "allowed": true}

upper := {"action": "ALLOW"}

flag := {"action": "flag", "reasons": ["noted"]}
`
	if err := os.WriteFile(filepath.Join(dir, "outputs.rego"), []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	// An unsigned directory, loaded with the flag on purpose (ADR-0045).
	d, err := Load(Options{Dirs: []string{dir}, AllowUnsigned: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		rule    string
		action  domain.Action
		allowed bool
		reason  string // a substring of the first reason
	}{
		{"custom/outputs/missing", domain.ActionBlock, false, `rule custom/outputs/missing (package custom.outputs) returned no "action"`},
		{"custom/outputs/empty", domain.ActionBlock, false, `rule custom/outputs/empty (package custom.outputs) returned unknown action ""`},
		{"custom/outputs/unknown", domain.ActionBlock, false, `rule custom/outputs/unknown (package custom.outputs) returned unknown action "permit"`},
		{"custom/outputs/number", domain.ActionBlock, false, `rule custom/outputs/number (package custom.outputs) returned an "action" that is not a string`},
		{"custom/outputs/upper", domain.ActionAllow, true, ""},
		{"custom/outputs/flag", domain.ActionFlag, true, "noted"},
	} {
		dec, err := d.Decide(context.Background(), tt.rule, map[string]any{})
		if err != nil {
			t.Fatalf("%s: %v", tt.rule, err)
		}
		if dec.Action != tt.action || dec.Allowed != tt.allowed {
			t.Errorf("%s: action %v allowed %v, want %v %v", tt.rule, dec.Action, dec.Allowed, tt.action, tt.allowed)
		}
		if tt.reason != "" && (len(dec.Reasons) == 0 || !strings.Contains(dec.Reasons[0], tt.reason)) {
			t.Errorf("%s: reasons %q, want one containing %q", tt.rule, dec.Reasons, tt.reason)
		}
	}
}

func TestBundleUnitTests(t *testing.T) {
	rep, err := Test(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) < 20 {
		t.Fatalf("expected at least 20 Rego tests, got %d", len(rep.Results))
	}
	for _, r := range rep.Results {
		if !r.Pass {
			t.Errorf("%s.%s: %s", r.Package, r.Name, r.Error)
		}
	}
}

// TestCoverageCountsPolicyFilesOnly (B295): Test reports the lines of each
// policy file its tests evaluated; a test file is not counted, and the
// total is the sum of the files. testdata/coverage has one rule its test
// evaluates and one it never reaches.
func TestCoverageCountsPolicyFilesOnly(t *testing.T) {
	dir := filepath.Join("testdata", "coverage")
	rep, err := Test(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	c := rep.Coverage
	var covered, notCovered int
	var rules *FileCoverage
	for i, f := range c.Files {
		if strings.HasSuffix(f.File, "_test.rego") {
			t.Errorf("test file %s counted", f.File)
		}
		if f.File == filepath.Join(dir, "rules.rego") {
			rules = &c.Files[i]
		}
		covered, notCovered = covered+f.Covered, notCovered+f.NotCovered
	}
	if rules == nil || rules.Covered != 1 || rules.NotCovered != 1 || rules.Percent() != 50 {
		t.Fatalf("rules.rego: %+v, want 1 line covered and 1 not", rules)
	}
	if covered != c.Covered || notCovered != c.NotCovered || c.Percent() <= 0 || c.Percent() >= 100 {
		t.Fatalf("total %+v does not add up to the files (%d covered, %d not)", c, covered, notCovered)
	}
}

func TestDecide(t *testing.T) {
	d, err := New()
	if err != nil {
		t.Fatal(err)
	}
	dec, err := d.Decide(context.Background(), "cigua/runtime/decision", map[string]any{
		"profile":          map[string]any{"default_action": "block", "failure_mode": "open", "rules": map[string]any{}},
		"detections":       []any{map[string]any{"id": "CG-PI-001", "score": 0.95}},
		"failed_detectors": []any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if dec.Action != domain.ActionBlock || dec.Allowed || len(dec.Reasons) == 0 || dec.ID == "" {
		t.Fatalf("unexpected decision %+v", dec)
	}
}

func TestDecideUnknownRule(t *testing.T) {
	d, _ := New()
	if _, err := d.Decide(context.Background(), "cigua/nope/decision", map[string]any{}); err == nil {
		t.Fatal("want error for undefined rule")
	}
}

// TestCustomRulesDir loads the example custom rules from disk the way a
// deployment does: copied, signed, then verified (ADR-0045).
func TestCustomRulesDir(t *testing.T) {
	dir := t.TempDir()
	src := "../../../policies/rego/custom"
	ents, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		write(t, dir, map[string]string{e.Name(): string(b)})
	}
	s := testKey(t)
	sign(t, s, dir, signedAt)
	d, err := Load(Options{Dirs: []string{dir}, Verifier: trust(s)})
	if err != nil {
		t.Fatal(err)
	}
	dec, err := d.Decide(context.Background(), "cigua/ci/decision", map[string]any{
		"profile":         map[string]any{"fail_on": "high"},
		"failed_scanners": []any{},
		"findings": []any{map[string]any{
			"detection_id": "CG-SC-009", "severity": "info", "location": "m.pkl", "source": "pickle",
			"attributes": map[string]any{"globals": "collections.OrderedDict,os.system"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if dec.Allowed {
		t.Fatalf("custom rule should fail the gate: %+v", dec)
	}
}
