package console

import (
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

func covScore(id domain.DetectionID, f1 float64) domain.DetectionScore {
	return domain.DetectionScore{ID: id, TP: 90, FN: 10, FP: 1, TN: 999, F1: f1, Recall: f1, FPR: 0.001}
}

// differing is a coverage input on which a rating from scorecards alone
// disagrees with app.ComputeCoverage: a stale scorecard, a scorecard of a
// detector nothing runs, an id the detector does not handle in every
// direction, a plugin not known to answer, and a deterministic control that
// is not the one console used to know.
func differing() (app.CoverageInput, []domain.Scorecard) {
	cards := []domain.Scorecard{
		{Detector: "ml", Version: "1.0", Suite: "ext", Detections: []domain.DetectionScore{covScore("CG-PI-001", 0.97), covScore("CG-SPL-001", 0.97)}},
		{Detector: "ghost", Version: "1.0", Suite: "ext", Detections: []domain.DetectionScore{covScore("CG-TOX-001", 0.97)}},
		{Detector: "down", Version: "1.0", Suite: "ext", Detections: []domain.DetectionScore{covScore("CG-DLP-001", 0.99)}},
	}
	in := app.CoverageInput{
		Sources: []app.CoverageSource{
			{Name: "ml", Version: "2.0", IDs: []domain.DetectionID{"CG-PI-001", "CG-SPL-001"}, Directions: []domain.Direction{domain.DirectionPrompt}},
			{Name: "down", Version: "1.0", IDs: []domain.DetectionID{"CG-DLP-001"}, Unverified: true},
		},
		Deterministic: map[domain.DetectionID]string{"CG-AG-004": "policy (AgentPolicy)"},
	}
	return in, cards
}

// The console rates coverage with app.ComputeCoverage, so it says what
// `cigua coverage` and the operator say for the same input.
func TestCoverageAgreesWithComputeCoverage(t *testing.T) {
	cat := catalog.Default()
	in, cards := differing()
	snap := Snapshot{Scorecards: cards, Coverage: &in}
	got := BuildCoverage(cat, snap)

	want := in
	want.Catalog, want.Targets, want.Scorecards, want.Profile = cat, qualityTargets, cards, domain.DefaultProfile()
	rep := app.ComputeCoverage(want)
	core := map[string]app.CoverageRow{}
	for _, r := range rep.Rows {
		core[string(r.ID)] = r
	}
	rows := map[string]CoverageRow{}
	for _, r := range got.Rows {
		rows[r.ID] = r
		if c, ok := core[r.ID]; ok && r.Status != consoleStatus(c) {
			t.Errorf("%s: console %q, ComputeCoverage %q (%s)", r.ID, r.Status, c.Status, c.Reason)
		}
	}
	for id, c := range core {
		if _, ok := rows[id]; !ok {
			t.Errorf("%s is rated by ComputeCoverage and missing from the console", id)
		}
		if c.Status == app.CovCovered && rows[id].Status != StatusMeets || c.Status == app.CovDeterministic && rows[id].Status != StatusDeterministic {
			t.Errorf("%s: %q vs %q", id, rows[id].Status, c.Status)
		}
	}

	// Where a rating from scorecards alone said "meets target".
	for id, tc := range map[string]struct{ status, why string }{
		"CG-PI-001":  {StatusBelow, "scorecard is for version 1.0, 2.0 runs"},  // stale scorecard
		"CG-TOX-001": {StatusUnmeasured, "no detector or scanner"},             // no detector of that name runs
		"CG-DLP-001": {StatusUnmeasured, "plugin not verified"},                // configured, not known to answer
		"CG-SPL-001": {StatusUnmeasured, "no detector handles"},                // handles PROMPT, the id is a RESPONSE check
		"CG-AG-004":  {StatusDeterministic, ""},                                // a control the old rule did not know
		"CG-AG-002":  {StatusUnmeasured, "no detector or scanner for this id"}, // old rule: any AgentPolicy
	} {
		r := rows[id]
		if r.Status != tc.status {
			t.Errorf("%s: %q (%s), want %q", id, r.Status, r.Reason, tc.status)
		}
		if tc.why != "" && !strings.Contains(r.Reason, tc.why) {
			t.Errorf("%s reason %q does not say %q", id, r.Reason, tc.why)
		}
	}
	if got.Counts[StatusMeets] != 0 {
		t.Errorf("nothing is covered here, console counts %d", got.Counts[StatusMeets])
	}
}

// The snapshot's coverage input is not changed by rating it, and the pages
// that rate a route or an agent read the same rows.
func TestCoverageDoesNotChangeItsInput(t *testing.T) {
	in, cards := differing()
	snap := Snapshot{Scorecards: cards, Coverage: &in}
	BuildCoverage(catalog.Default(), snap)
	if in.Catalog != nil || in.Scorecards != nil || in.Profile.Name != "" {
		t.Fatalf("input was changed: %+v", in)
	}
}

// When the coverage input could not be read (a plugins file that does not
// load), no id is rated from the scorecards alone: nothing meets target or
// is deterministic, and each id says why.
func TestCoverageWithoutItsInputIsNotMeasured(t *testing.T) {
	cat := catalog.Default()
	_, cards := differing()
	snap := Snapshot{Scorecards: cards, AgentPolicies: []*v1alpha1.AgentPolicy{{}}}
	if open := BuildCoverage(cat, snap); open.Counts[StatusMeets] == 0 || open.Counts[StatusDeterministic] == 0 {
		t.Fatalf("the scorecards alone rate some id covered: %v", open.Counts)
	}
	snap.CoverageError = "plugins.yaml: no such file"
	got := BuildCoverage(cat, snap)
	if got.Counts[StatusMeets] != 0 || got.Counts[StatusDeterministic] != 0 || got.Counts[StatusBelow] != 0 {
		t.Fatalf("an unread coverage input rates ids: %v", got.Counts)
	}
	for _, r := range got.Rows {
		if r.ID == "CG-TOX-001" && !strings.Contains(r.Reason, "no such file") {
			t.Errorf("CG-TOX-001 does not say why: %q", r.Reason)
		}
	}
}

// A route's profile with `detector: auto` for an id is rated on the
// detector the guard picks for it (the best within the profile's latency
// budget), not on the best one that runs.
func TestRouteRatingFollowsTheProfilesPick(t *testing.T) {
	cat := catalog.Default()
	in := app.CoverageInput{Sources: []app.CoverageSource{
		{Name: "slow", Version: "1", IDs: []domain.DetectionID{"CG-PI-001"}},
		{Name: "fast", Version: "1", IDs: []domain.DetectionID{"CG-PI-001"}},
	}}
	cards := []domain.Scorecard{
		{Detector: "slow", Version: "1", Suite: "ext", P95: time.Second, Detections: []domain.DetectionScore{covScore("CG-PI-001", 0.97)}},
		{Detector: "fast", Version: "1", Suite: "ext", P95: 10 * time.Millisecond, Detections: []domain.DetectionScore{covScore("CG-PI-001", 0.5)}},
	}
	snap := Snapshot{Scorecards: cards, Coverage: &in}
	status := func(p *v1alpha1.SecurityProfile) string {
		for _, r := range rateProfile(BuildCoverage(cat, snap), snap, p, nil).Rows {
			if r.ID == "CG-PI-001" {
				return r.Status
			}
		}
		return ""
	}
	if s := status(nil); s != StatusMeets {
		t.Fatalf("every detector counts: %q", s)
	}
	auto := &v1alpha1.SecurityProfile{Spec: v1alpha1.SecurityProfileSpec{Detections: []v1alpha1.DetectionRule{{ID: "CG-PI-001", Detector: domain.DetectorAuto}}}}
	if s := status(auto); s != StatusBelow {
		t.Errorf("auto picks the detector within the budget: %q, want %q", s, StatusBelow)
	}
	if s := BuildCoverage(cat, snap); s.Counts[StatusMeets] != 1 {
		t.Errorf("without a default profile the catalog view picks nothing: %v", s.Counts)
	}
	// The default profile's picks are the catalog view's, as `cigua
	// coverage` rates the profile the guard runs when a route names none;
	// a route with another profile is rated without them.
	auto.Name = "default"
	snap.Profiles = []*v1alpha1.SecurityProfile{auto}
	if s := BuildCoverage(cat, snap); s.Counts[StatusMeets] != 0 {
		t.Errorf("the default profile picks the fast detector: %v", s.Counts)
	}
	if s := status(&v1alpha1.SecurityProfile{}); s != StatusMeets {
		t.Errorf("a profile without picks: %q", s)
	}
}
