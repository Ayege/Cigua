package app

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
)

// decodeInput reads a rule input as its typed contract, refusing a field
// the type does not have: a test reads what the rule reads.
func decodeInput[T any](t *testing.T, in map[string]any) T {
	t.Helper()
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var out T
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("rule input %s is not a %T: %v", b, out, err)
	}
	return out
}

// TestProfileInputMatchesItsType: the runtime rule's profile map, built
// apart from the typed ProfileInput the gates send, carries the same fields
// and values (B140).
func TestProfileInputMatchesItsType(t *testing.T) {
	p := domain.DefaultProfile()
	p.AllowedTopics = []string{"billing"}
	p.MaxRiskScore, p.MaxRiskRegression = 40, 5
	for _, d := range domain.Directions() {
		typed, err := inputMap(newProfileInput(p, d))
		if err != nil {
			t.Fatal(err)
		}
		untyped, err := inputMap(profileInput(p, d))
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(typed, untyped) {
			t.Fatalf("%s: profile map %v differs from ProfileInput %v", d, untyped, typed)
		}
	}
	// Lists are never null (B395).
	in, err := inputMap(newProfileInput(domain.Profile{}, domain.DirectionPrompt))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"allowed_topics", "blocked_topics"} {
		if in[k] == nil {
			t.Fatalf("%s reaches Rego as null", k)
		}
	}
}

// TestGateBenchInput (B140): the Bench gate's input is a BenchGateInput,
// with durations in milliseconds, the error rate derived, no baseline when
// none is given, and the rule's decision returned as the gate's.
func TestGateBenchInput(t *testing.T) {
	var got []map[string]any
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleBenchGate: func(in map[string]any) domain.Decision {
		got = append(got, in)
		return domain.Decision{Allowed: len(got) == 1, Reasons: []string{"r"}}
	}}}
	sc := domain.Scorecard{Detector: "kw", Version: "1.2.0", Suite: "seed", Samples: 10, Errors: 1, P95: 12500 * time.Microsecond,
		Detections: []domain.DetectionScore{{ID: "CG-PI-001", F1: 0.9, Recall: 0.8, TP: 4, FN: 1}}}
	l := BenchLimits{MaxF1Drop: 0.02, P95Budget: 50 * time.Millisecond, Targets: map[domain.DetectionID]BenchTarget{"CG-PI-001": {MinF1: 0.85}}}
	uc := &GateBench{Policy: pol}
	if g, err := uc.Gate(context.Background(), sc, &sc, l); err != nil || !g.Passed {
		t.Fatalf("gate = %+v %v", g, err)
	}
	if g, err := uc.Gate(context.Background(), sc, nil, BenchLimits{}); err != nil || g.Passed || len(g.Reasons) != 1 {
		t.Fatalf("gate = %+v %v", g, err)
	}
	in := decodeInput[BenchGateInput](t, got[0])
	c := in.Candidate
	if c.Detector != "kw" || c.Version != "1.2.0" || c.Suite != "seed" || c.Samples != 10 || c.Errors != 1 || c.ErrorRate != 0.1 || c.P95Ms != 12.5 {
		t.Fatalf("candidate %+v", c)
	}
	if d := c.Detections["CG-PI-001"]; d.F1 != 0.9 || d.Recall != 0.8 || d.TP != 4 || d.FN != 1 {
		t.Fatalf("detection %+v", d)
	}
	if in.Baseline == nil || in.Baseline.Detections["CG-PI-001"].F1 != 0.9 {
		t.Fatalf("baseline %+v", in.Baseline)
	}
	if lim := in.Limits; lim.MaxF1Drop != 0.02 || lim.P95BudgetMs != 50 || lim.Targets["CG-PI-001"].MinF1 != 0.85 {
		t.Fatalf("limits %+v", lim)
	}
	if bare := decodeInput[BenchGateInput](t, got[1]); bare.Baseline != nil || bare.Limits.Targets == nil {
		t.Fatalf("without a baseline or targets: %+v", bare)
	}
	if _, ok := got[1]["baseline"]; ok {
		t.Fatal("the rule sees a baseline when none is given")
	}
}
