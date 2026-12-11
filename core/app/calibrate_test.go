package app

import (
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

func point(t float64, tp, fn, fp, tn int) domain.ThresholdPoint {
	return domain.ThresholdPoint{Threshold: t, DetectionScore: domain.DetectionScore{TP: tp, FN: fn, FP: fp, TN: tn}}
}

// dev is a sweep over 40 positives and 200 negatives whose recommendation
// at a 1% budget is 0.6 (recall 0.9, FPR 0.01).
var dev = []domain.ThresholdPoint{point(0.5, 38, 2, 6, 194), point(0.6, 36, 4, 2, 198), point(0.7, 30, 10, 1, 199), point(0.8, 20, 20, 0, 200)}

func sweepCard(suite string, sweeps ...domain.Sweep) domain.Scorecard {
	return domain.Scorecard{Detector: "ml", Suite: suite, SuiteVer: "1", Normalized: true, Sweeps: sweeps}
}

// TestCalibrate (B279): each id's merged sweep proposes the threshold with
// the best recall within the budget, next to the one the profile applies,
// unless a rule or the samples say to keep it.
func TestCalibrate(t *testing.T) {
	prof := domain.DefaultProfile()
	prof.Detections = map[domain.DetectionID]domain.DetectionRule{
		"CG-DLP-001": {Enabled: true, Action: domain.ActionRedact, Threshold: 0.7},
		"CG-TOX-001": {Enabled: false, Action: domain.ActionFlag, Threshold: 0.7},
		"CG-PI-003":  {Enabled: true, Action: domain.ActionBlock, Threshold: 0.7, MinDetectors: 2},
		"CG-SPL-001": {Enabled: true, Action: domain.ActionBlock, Threshold: 0.6},
	}
	few := []domain.ThresholdPoint{point(0.5, 10, 0, 0, 200), point(0.9, 5, 5, 0, 200)}
	tests := []struct {
		id       domain.DetectionID
		points   []domain.ThresholdPoint
		from, to float64
		kept     string
	}{
		{"CG-DLP-001", dev, 0.7, 0.6, ""},
		{"CG-PI-001", dev, 0.5, 0.6, ""}, // no rule: the default threshold
		{"CG-TOX-001", dev, 0.7, 0.7, "disabled"},
		{"CG-PI-003", dev, 0.7, 0.7, "minDetectors 2"},
		{"CG-SPL-001", dev, 0.6, 0.6, "already the recommended threshold"},
		{"CG-TOP-001", few, 0.5, 0.5, "too few positives (10 < 20)"},
		{"CG-GND-001", []domain.ThresholdPoint{point(0.5, 40, 0, 0, 50)}, 0.5, 0.5, "too few negatives (50 < 100)"},
		{"CG-DLP-003", []domain.ThresholdPoint{point(0.5, 40, 0, 20, 180), point(0.9, 30, 10, 3, 197)}, 0.5, 0.5, "no threshold keeps"},
	}
	var sweeps []domain.Sweep
	for _, tc := range tests {
		sweeps = append(sweeps, domain.Sweep{ID: tc.id, Points: tc.points})
	}
	c, err := Calibrate(prof, []domain.Scorecard{sweepCard("dev", sweeps...)}, CalibrateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[domain.DetectionID]ThresholdProposal{}
	for _, p := range c.Proposals {
		got[p.ID] = p
	}
	for _, tc := range tests {
		p := got[tc.id]
		if p.From != tc.from || p.To != tc.to || (tc.kept == "") != p.Changed() || !strings.Contains(p.Kept, tc.kept) {
			t.Errorf("%s: %v -> %v kept %q, want %v -> %v kept %q", tc.id, p.From, p.To, p.Kept, tc.from, tc.to, tc.kept)
		}
	}
	if d := got["CG-DLP-001"]; d.Current == nil || d.Current.Recall != 0.75 || d.Proposed.Recall != 0.9 || d.Positives != 40 || d.Negatives != 200 {
		t.Errorf("CG-DLP-001 points: %+v", d)
	}
	if th := c.Thresholds(); len(th) != 2 || th["CG-DLP-001"] != 0.6 || th["CG-PI-001"] != 0.6 {
		t.Errorf("thresholds = %v", th)
	}
}

// Two suites' sweeps of one id are added before the recommendation: here
// neither alone has the 100 negatives a 1% budget needs, together they do.
func TestCalibrateMergesSuites(t *testing.T) {
	a := domain.Sweep{ID: "CG-DLP-001", Points: []domain.ThresholdPoint{point(0.5, 20, 0, 1, 59), point(0.75, 15, 5, 0, 60)}}
	b := domain.Sweep{ID: "CG-DLP-001", Points: []domain.ThresholdPoint{point(0.5, 20, 0, 0, 60), point(0.75, 18, 2, 0, 60)}}
	for _, cards := range [][]domain.Scorecard{{sweepCard("a", a)}, {sweepCard("b", b)}} {
		c, _ := Calibrate(domain.DefaultProfile(), cards, CalibrateOptions{})
		if c.Proposals[0].Changed() || !strings.Contains(c.Proposals[0].Kept, "too few negatives") {
			t.Fatalf("one suite: %+v", c.Proposals[0])
		}
	}
	c, err := Calibrate(domain.DefaultProfile(), []domain.Scorecard{sweepCard("a", a), sweepCard("b", b)}, CalibrateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p := c.Proposals[0]
	if p.Positives != 40 || p.Negatives != 120 || p.Kept != "already the recommended threshold" || p.Proposed.FPR != 1.0/120 || strings.Join(c.Suites, ",") != "a@1,b@1" {
		t.Fatalf("merged: %+v (suites %v)", p, c.Suites)
	}
}

func TestCalibrateRefuses(t *testing.T) {
	sw := domain.Sweep{ID: "CG-DLP-001", Points: dev}
	other := sweepCard("b", sw)
	other.Detector = "coraza"
	for name, cards := range map[string][]domain.Scorecard{
		"no scorecard":       nil,
		"no sweep":           {sweepCard("a")},
		"two detectors":      {sweepCard("a", sw), other},
		"one without sweeps": {sweepCard("a", sw), sweepCard("b")},
	} {
		if _, err := Calibrate(domain.DefaultProfile(), cards, CalibrateOptions{}); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	raw := sweepCard("a", sw)
	raw.Normalized = false
	if c, _ := Calibrate(domain.DefaultProfile(), []domain.Scorecard{raw}, CalibrateOptions{}); !c.Raw {
		t.Error("a raw scorecard is not reported")
	}
}
