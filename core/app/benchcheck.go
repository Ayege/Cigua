package app

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/ayege/cigua/core/domain"
)

// CheckBench is one scheduled quality check (ADR-0035): run a detector on a
// suite, gate the new scorecard against a baseline scorecard and absolute
// targets, and record a bench_regression decision event when the gate
// fails. Alert rules on the bench-regressions view turn that into a page or
// a message. It is how a running detector's quality is watched over time:
// a plugin, model or dependency change that lowers recall or raises false
// positives shows up the next night.
type CheckBench struct {
	Bench     *RunBench
	Gate      *GateBench
	Decisions *DecisionLog
}

// BenchCheckResult is the outcome of one check.
type BenchCheckResult struct {
	Name      string
	Scorecard domain.Scorecard
	Gate      BenchGate
}

// Check runs detector on suite and gates the result.
func (uc *CheckBench) Check(ctx context.Context, name, detector string, suite domain.BenchSuite, opts BenchOptions,
	baseline *domain.Scorecard, limits BenchLimits) (BenchCheckResult, error) {
	sc, err := uc.Bench.Run(ctx, detector, suite, opts)
	if err != nil {
		return BenchCheckResult{Name: name}, err
	}
	g, err := uc.Gate.Gate(ctx, sc, baseline, limits)
	if err != nil {
		return BenchCheckResult{Name: name, Scorecard: sc}, err
	}
	if !g.Passed {
		uc.Decisions.Record(ctx, benchRegressionEvent(name, sc, baseline, g))
	}
	return BenchCheckResult{Name: name, Scorecard: sc, Gate: g}, nil
}

// benchRegressionEvent names the detector, the suite and the ids the gate
// reasons mention. Like every decision event it holds no content.
func benchRegressionEvent(name string, sc domain.Scorecard, baseline *domain.Scorecard, g BenchGate) domain.DecisionEvent {
	var ids []domain.DetectionID
	for _, d := range sc.Detections {
		for _, r := range g.Reasons {
			if strings.Contains(r, string(d.ID)) && !slices.Contains(ids, d.ID) {
				ids = append(ids, d.ID)
			}
		}
	}
	head := fmt.Sprintf("check %s: %s %s on %s %s failed its gate", name, sc.Detector, sc.Version, sc.Suite, sc.SuiteVer)
	if baseline != nil {
		head += fmt.Sprintf(" (baseline %s %s)", baseline.Detector, baseline.Version)
	}
	return domain.DecisionEvent{Kind: domain.KindBenchRegression, Action: domain.ActionFlag, Control: domain.ControlDetector,
		Detector: sc.Detector, Detections: ids, Reasons: append([]string{head}, g.Reasons...), Actor: "cigua bench check", Profile: name}
}
