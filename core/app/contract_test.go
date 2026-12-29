package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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

// fill sets every field of v, at any depth, to a value that is not zero,
// and every list and map to one entry; n makes the values differ.
func fill(v reflect.Value, n *int) {
	*n++
	switch v.Kind() {
	case reflect.Struct:
		for i := range v.NumField() {
			fill(v.Field(i), n)
		}
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem(), n)
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(v.Index(0), n)
	case reflect.Map:
		k, e := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		fill(k, n)
		fill(e, n)
		v.Set(reflect.MakeMap(v.Type()))
		v.SetMapIndex(k, e)
	case reflect.String:
		v.SetString(fmt.Sprintf("v%d", *n))
	case reflect.Int:
		v.SetInt(int64(*n))
	case reflect.Float64:
		v.SetFloat(float64(*n) + 0.5)
	case reflect.Bool:
		v.SetBool(true)
	default:
		panic("fill: no value for " + v.Type().String())
	}
}

// TestInputAsMapMatchesItsType: asMap of the runtime and posture inputs,
// written by hand, is what inputMap makes of the same value: with every
// field of the type set, so a field added to the type and not to asMap
// fails here, and with none, where a nil list or map is an empty one.
func TestInputAsMapMatchesItsType(t *testing.T) {
	var runtime RuntimeInput
	var posture PostureInput
	n := 0
	fill(reflect.ValueOf(&runtime).Elem(), &n)
	fill(reflect.ValueOf(&posture).Elem(), &n)
	for name, tc := range map[string]struct {
		got   map[string]any
		typed any
	}{
		"runtime, every field": {runtime.asMap(), runtime},
		"runtime, nil lists": {RuntimeInput{}.asMap(), RuntimeInput{
			Profile: RuntimeProfileInput{Rules: map[string]RuntimeRuleInput{}, AllowedTopics: []string{}, BlockedTopics: []string{}},
			Content: ContentInput{Attributes: map[string]string{}}, Detections: []DetectionInput{}, FailedDetectors: []string{}}},
		"posture, every field": {posture.asMap(), posture},
		"posture, no assets":   {PostureInput{}.asMap(), PostureInput{Assets: []AssetInput{}}},
		"posture, nil map":     {PostureInput{Assets: []AssetInput{{}}}.asMap(), PostureInput{Assets: []AssetInput{{Properties: map[string]string{}}}}},
	} {
		want, err := inputMap(tc.typed)
		if err != nil {
			t.Fatal(err)
		}
		got, err := inputMap(tc.got)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: asMap gives\n%v\nwant\n%v", name, got, want)
		}
	}
}

// TestRuntimeProfileMatchesTheGates: the runtime rule reads the profile the
// gates read, except for what only the file gate decides on.
func TestRuntimeProfileMatchesTheGates(t *testing.T) {
	p := domain.DefaultProfile()
	p.AllowedTopics, p.BlockedTopics = []string{"billing"}, []string{"politics"}
	p.MaxRiskScore, p.MaxRiskRegression = 40, 5
	p.Detections = map[domain.DetectionID]domain.DetectionRule{"CG-PI-001": {Enabled: true, Action: domain.ActionBlock, ActionSet: true,
		Threshold: 0.3, MinDetectors: 2, Severity: domain.SeverityHigh}, "CG-DLP-001": {}}
	for _, d := range domain.Directions() {
		gate, err := inputMap(newProfileInput(p, d))
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range gate["rules"].(map[string]any) {
			delete(r.(map[string]any), "action_set")
			delete(r.(map[string]any), "severity")
		}
		runtime, err := inputMap(newRuntimeProfileInput(p, d))
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(gate, runtime) {
			t.Fatalf("%s: runtime profile %v differs from the gates' %v", d, runtime, gate)
		}
	}
	// Lists are never null.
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

// TestGateBenchInput: the Bench gate's input is a BenchGateInput,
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
