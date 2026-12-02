package opa

import (
	"context"
	"testing"

	"github.com/thureon/thureon/core/domain"
)

func TestBundleUnitTests(t *testing.T) {
	results, err := Test(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(results) < 20 {
		t.Fatalf("expected at least 20 Rego tests, got %d", len(results))
	}
	for _, r := range results {
		if !r.Pass {
			t.Errorf("%s.%s: %s", r.Package, r.Name, r.Error)
		}
	}
}

func TestDecide(t *testing.T) {
	d, err := New()
	if err != nil {
		t.Fatal(err)
	}
	dec, err := d.Decide(context.Background(), "thureon/runtime/decision", map[string]any{
		"profile":          map[string]any{"default_action": "block", "failure_mode": "open", "rules": map[string]any{}},
		"detections":       []any{map[string]any{"id": "TH-PI-001", "score": 0.95}},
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
	if _, err := d.Decide(context.Background(), "thureon/nope/decision", map[string]any{}); err == nil {
		t.Fatal("want error for undefined rule")
	}
}

func TestCustomRulesDir(t *testing.T) {
	d, err := New("../../../policies/rego/custom")
	if err != nil {
		t.Fatal(err)
	}
	dec, err := d.Decide(context.Background(), "thureon/ci/decision", map[string]any{
		"profile":         map[string]any{"fail_on": "high"},
		"failed_scanners": []any{},
		"findings": []any{map[string]any{
			"detection_id": "TH-SC-009", "severity": "info", "location": "m.pkl", "source": "pickle",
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
