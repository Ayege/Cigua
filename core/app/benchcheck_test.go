package app_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

type sinkDecisions struct{ events []domain.DecisionEvent }

func (s *sinkDecisions) PublishDecisions(_ context.Context, es ...domain.DecisionEvent) error {
	s.events = append(s.events, es...)
	return nil
}

// A failed scheduled check records one bench_regression event naming the
// detector and the failing id; a passing one records nothing.
func TestCheckBench(t *testing.T) {
	minF1 := 0.0
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{
		app.RuleBenchGate: func(in map[string]any) domain.Decision {
			c := in["candidate"].(map[string]any)["detections"].(map[string]any)["CG-PI-001"].(map[string]any)
			if f1, _ := c["f1"].(json.Number).Float64(); f1 < minF1 {
				return domain.Decision{Allowed: false, Reasons: []string{"CG-PI-001: F1 below target"}}
			}
			return domain.Decision{Allowed: true}
		},
	}}
	dets := &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "kw", Version: "1.2.0", Detections: []domain.DetectionID{"CG-PI-001"}}}, Funcs: map[string]fakes.DetectorFunc{"kw": keyword}}
	sink := &sinkDecisions{}
	uc := &app.CheckBench{Bench: &app.RunBench{Detectors: dets, Clock: fakes.Clock{}}, Gate: &app.GateBench{Policy: pol},
		Decisions: &app.DecisionLog{Publisher: sink, Clock: fakes.Clock{}, IDs: &fakes.IDGen{}}}
	opts := app.BenchOptions{Threshold: 0.5, Concurrency: 1, Warmup: -1}

	res, err := uc.Check(context.Background(), "nightly", "kw", benchSuite(), opts, nil, app.BenchLimits{})
	if err != nil || !res.Gate.Passed || len(sink.events) != 0 {
		t.Fatalf("passing check: %+v %v events=%v", res.Gate, err, sink.events)
	}
	minF1 = 1.1
	res, err = uc.Check(context.Background(), "nightly", "kw", benchSuite(), opts, nil, app.BenchLimits{})
	if err != nil || res.Gate.Passed || len(sink.events) != 1 {
		t.Fatalf("failing check: %+v %v events=%v", res.Gate, err, sink.events)
	}
	e := sink.events[0]
	if e.Kind != domain.KindBenchRegression || e.Detector != "kw" || len(e.Detections) != 1 || e.Detections[0] != "CG-PI-001" || e.Profile != "nightly" {
		t.Fatalf("event = %+v", e)
	}
}
