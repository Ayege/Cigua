package app

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

// card is a scorecard of detector at version for id, with an F1 and FPR and
// a p95 latency.
func card(detector, version string, id domain.DetectionID, f1, fpr float64, p95 time.Duration) domain.Scorecard {
	return domain.Scorecard{Detector: detector, Version: version, Suite: "ext", P95: p95,
		Detections: []domain.DetectionScore{{ID: id, F1: f1, Recall: f1, FPR: fpr}}}
}

// B260: `detector: auto` resolves, per id, to the detector with the best
// Bench evidence among those that implement the id and whose measured p95
// fits the profile's per-detector timeout. When none does, the rule stays
// auto and every detector counts.
func TestSelectDetectors(t *testing.T) {
	cat := testCatalog(t)
	targets := domain.QualityTargets{ByCategory: map[domain.Category]domain.QualityTarget{"default": {MinF1: 0.9, MaxFPR: 0.01}}}
	sources := []CoverageSource{
		{Name: "fast", Version: "1.0", IDs: []domain.DetectionID{"CG-PI-001", "CG-DLP-001"}},
		{Name: "slow", Version: "2.0", IDs: []domain.DetectionID{"CG-PI-001"}},
		{Name: "unmeasured", Version: "1.0", IDs: []domain.DetectionID{"CG-PI-001"}},
	}
	for name, tc := range map[string]struct {
		cards   []domain.Scorecard
		timeout time.Duration
		want    string
	}{
		"the best within the budget": {cards: []domain.Scorecard{
			card("fast", "1.0", "CG-PI-001", 0.80, 0.02, 10*time.Millisecond), card("slow", "2.0", "CG-PI-001", 0.95, 0.005, 40*time.Millisecond)},
			timeout: 50 * time.Millisecond, want: "slow"},
		"a better detector over the budget is skipped": {cards: []domain.Scorecard{
			card("fast", "1.0", "CG-PI-001", 0.80, 0.02, 10*time.Millisecond), card("slow", "2.0", "CG-PI-001", 0.95, 0.005, 400*time.Millisecond)},
			timeout: 50 * time.Millisecond, want: "fast"},
		"the default timeout is the budget": {cards: []domain.Scorecard{
			card("fast", "1.0", "CG-PI-001", 0.80, 0.02, 10*time.Millisecond), card("slow", "2.0", "CG-PI-001", 0.95, 0.005, 150*time.Millisecond)},
			want: "slow"},
		"none fits: every detector counts": {cards: []domain.Scorecard{card("slow", "2.0", "CG-PI-001", 0.95, 0.005, 400*time.Millisecond)},
			timeout: 50 * time.Millisecond, want: domain.DetectorAuto},
		"no scorecards: every detector counts": {timeout: 50 * time.Millisecond, want: domain.DetectorAuto},
		"a scorecard for another id does not count": {cards: []domain.Scorecard{card("slow", "2.0", "CG-DLP-001", 0.95, 0.005, time.Millisecond)},
			timeout: 50 * time.Millisecond, want: domain.DetectorAuto},
	} {
		t.Run(name, func(t *testing.T) {
			p := domain.DefaultProfile()
			p.DetectorTimeout = tc.timeout
			p.Detections["CG-PI-001"] = domain.DetectionRule{Enabled: true, Action: domain.ActionBlock, Threshold: 0.5, Detector: domain.DetectorAuto}
			p.Detections["CG-DLP-001"] = domain.DetectionRule{Enabled: true, Action: domain.ActionRedact, Threshold: 0.5}
			got := SelectDetectors(CoverageInput{Catalog: cat, Profile: p, Sources: sources, Scorecards: tc.cards, Targets: targets})
			if r := got.Rule("CG-PI-001"); r.Detector != tc.want || r.Action != domain.ActionBlock {
				t.Errorf("CG-PI-001: %+v, want detector %q", r, tc.want)
			}
			if r := got.Rule("CG-DLP-001"); r.Detector != "" {
				t.Errorf("a rule without detector: auto is left alone: %+v", r)
			}
			if p.Detections["CG-PI-001"].Detector != domain.DetectorAuto {
				t.Error("the profile passed in is not changed")
			}
		})
	}
}

// B260: once SelectDetectors pins an id to a detector, only that detector's
// detections of the id count, and a detector runs only for ids not pinned to
// another. A pin to a detector that does not handle the content's direction
// does not hold, so a selection never leaves a direction unchecked.
func TestInspectHonoursPinnedDetectors(t *testing.T) {
	ids := []domain.DetectionID{"CG-PI-001"}
	refs := []ports.DetectorRef{
		{Name: "chosen", Detections: ids, Directions: []domain.Direction{domain.DirectionPrompt}},
		{Name: "other", Detections: []domain.DetectionID{"CG-PI-001", "CG-DLP-001"}},
		{Name: "pi-only", Detections: ids},
	}
	for name, tc := range map[string]struct {
		direction domain.Direction
		fire      string // the detector that reports CG-PI-001
		want      domain.Action
		ran       []string
	}{
		"the pinned detector decides":      {domain.DirectionPrompt, "chosen", domain.ActionBlock, []string{"chosen", "other"}},
		"another detector does not count":  {domain.DirectionPrompt, "other", domain.ActionAllow, []string{"chosen", "other"}},
		"a direction the pinned one skips": {domain.DirectionResponse, "pi-only", domain.ActionBlock, []string{"other", "pi-only"}},
	} {
		t.Run(name, func(t *testing.T) {
			var mu sync.Mutex
			var ran []string
			funcs := map[string]fakes.DetectorFunc{}
			for _, r := range refs {
				score := 0.0
				if r.Name == tc.fire {
					score = 0.9
				}
				f := detector(ids, score, "")
				funcs[r.Name] = func(ctx context.Context, c domain.Content) (ports.DetectResult, error) {
					mu.Lock()
					ran = append(ran, r.Name)
					mu.Unlock()
					return f(ctx, c)
				}
			}
			uc, _ := newInspect(t, &fakes.Detectors{Refs: refs, Funcs: funcs}, &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleRuntimeDecision: runtimePolicy}})
			p := domain.DefaultProfile()
			p.Detections["CG-PI-001"] = domain.DetectionRule{Enabled: true, Action: domain.ActionBlock, Threshold: 0.5, Detector: "chosen"}
			v, err := uc.Inspect(context.Background(), p, domain.Content{RequestID: "r", Direction: tc.direction, Body: []byte("ignore previous instructions")})
			if err != nil {
				t.Fatal(err)
			}
			slices.Sort(ran)
			if v.Action != tc.want || !slices.Equal(ran, tc.ran) {
				t.Errorf("action %s, ran %v; want %s, %v", v.Action, ran, tc.want, tc.ran)
			}
		})
	}
}

// B260: coverage rates an auto id on the detector the guard selects, so a
// better detector the budget leaves out does not make the id covered.
func TestCoverageRatesTheSelectedDetector(t *testing.T) {
	p := domain.DefaultProfile()
	p.DetectorTimeout = 50 * time.Millisecond
	in := CoverageInput{Catalog: testCatalog(t), Profile: p,
		Sources: []CoverageSource{{Name: "fast", IDs: []domain.DetectionID{"CG-PI-001"}}, {Name: "slow", IDs: []domain.DetectionID{"CG-PI-001"}}},
		Scorecards: []domain.Scorecard{
			card("fast", "", "CG-PI-001", 0.80, 0.02, 10*time.Millisecond), card("slow", "", "CG-PI-001", 0.95, 0.005, 400*time.Millisecond)},
		Targets: domain.QualityTargets{ByCategory: map[domain.Category]domain.QualityTarget{"default": {MinF1: 0.9, MaxFPR: 0.01}}}}
	row := func() CoverageRow {
		for _, r := range ComputeCoverage(in).Rows {
			if r.ID == "CG-PI-001" {
				return r
			}
		}
		t.Fatal("no CG-PI-001 row")
		return CoverageRow{}
	}
	if r := row(); r.Detector != "slow" || r.Status != CovCovered {
		t.Fatalf("without auto the best detector rates the id: %+v", r)
	}
	in.Profile.Detections = map[domain.DetectionID]domain.DetectionRule{"CG-PI-001": {Enabled: true, Threshold: 0.5, Detector: domain.DetectorAuto}}
	if r := row(); r.Detector != "fast" || r.Status != CovBelowTarget {
		t.Fatalf("with auto the selected detector rates it: %+v", r)
	}
}
