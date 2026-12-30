package store

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

func TestScorecardsRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := Scorecards{Dir: t.TempDir()}
	old := domain.Scorecard{Detector: "ml", Version: "1.0", Suite: "seed", Created: time.Unix(100, 0),
		Threshold: 0.5, Samples: 10, Notes: "labels role-play as injection", P95: 12500 * time.Microsecond,
		Detections: []domain.DetectionScore{{ID: "CG-PI-001", TP: 4, FN: 1, TN: 5, Precision: 1, Recall: 0.8, F1: 0.8889, Misses: []string{"p3"}}},
		Mutations:  []domain.MutationScore{{Mutation: "leetspeak", Positives: 5, Flagged: 1, Recall: 0.2}},
		Languages:  []domain.LanguageScore{{Language: "es", TP: 1, Recall: 1}},
		Sweeps: []domain.Sweep{{ID: "CG-PI-001", MaxFPR: 0.01, Found: true,
			Recommended: domain.ThresholdPoint{Threshold: 0.3, DetectionScore: domain.DetectionScore{ID: "CG-PI-001", TP: 3, FN: 1, Recall: 0.75}},
			Points: []domain.ThresholdPoint{{Threshold: 0.3, DetectionScore: domain.DetectionScore{ID: "CG-PI-001", TP: 3, FN: 1, Recall: 0.75}},
				{Threshold: 0.5, DetectionScore: domain.DetectionScore{ID: "CG-PI-001", TP: 1, FN: 3, Recall: 0.25}}}}, {ID: "CG-DLP-001", MaxFPR: 0.01}},
	}
	newer := old
	newer.Version, newer.Created = "1.1", time.Unix(200, 0)
	for _, c := range []domain.Scorecard{old, newer} {
		if err := st.Put(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	got, ok, err := st.Latest(ctx, "ml", "seed")
	if err != nil || !ok || got.Version != "1.1" {
		t.Fatalf("latest = %+v %v %v", got.Version, ok, err)
	}
	if got.P95 != 12500*time.Microsecond || got.Detections[0].Misses[0] != "p3" || got.Mutations[0].Recall != 0.2 || got.Languages[0].Language != "es" || got.Notes != "labels role-play as injection" {
		t.Fatalf("round trip lost data: %+v", got)
	}
	if s := got.Sweeps; len(s) != 2 || !s[0].Found || s[0].Recommended.Threshold != 0.3 || s[0].Points[1].Recall != 0.25 || s[1].Found {
		t.Fatalf("sweeps lost: %+v", s)
	}
	if _, ok, _ := st.Latest(ctx, "ml", "other"); ok {
		t.Fatal("found scorecard for wrong suite")
	}
	if all, _ := (Scorecards{Dir: t.TempDir() + "/missing"}).List(ctx); len(all) != 0 {
		t.Fatal("missing dir should be empty")
	}
}

func TestScorecardPathIsSanitized(t *testing.T) {
	p := Scorecards{Dir: "/x"}.path(domain.Scorecard{Detector: "../evil", Version: "1/2", Suite: "s"})
	if p != "/x/.._evil@1_2.s.yaml" {
		t.Fatalf("path = %s", p)
	}
}

// A check's baseline is the scorecard of the version that runs, else
// the newest release, of its detector on its suite, whatever the file names
// say and whatever order the files were written in. Another detector's, or
// another suite's, never counts, and an unversioned one comes after a release.
func TestScorecardsBaselinePicksTheNewestForTheRunningVersion(t *testing.T) {
	ctx := context.Background()
	st := Scorecards{Dir: t.TempDir()}
	put := func(detector, version, suite string, created int64) {
		t.Helper()
		if err := st.Put(ctx, domain.Scorecard{Detector: detector, Version: version, Suite: suite, Created: time.Unix(created, 0), Threshold: 0.5}); err != nil {
			t.Fatal(err)
		}
	}
	put("coraza-crs", "0.3.0", "seed", 300) // written last, but not the newest release
	put("coraza-crs", "0.10.0", "seed", 100)
	put("coraza-crs", "0.4.0", "seed", 200)
	put("coraza-crs", "unversioned", "seed", 900)
	put("coraza-crs", "9.9.9", "other", 900)
	put("ml-detectors", "5.0.0", "seed", 900)
	put("coraza-crs", "0.11.0-rc.1", "seed", 950) // a pre-release: above 0.10.0 by version, never the newest release
	for _, tc := range []struct{ running, want string }{
		{"0.4.0", "0.4.0"},             // the running version's own scorecard
		{"0.3.0", "0.3.0"},             // an older running version keeps its own
		{"", "0.10.0"},                 // unknown: the newest release, by version and not by date
		{"0.5.0", "0.10.0"},            // no scorecard of it yet: the newest release
		{"unversioned", "0.10.0"},      // an unversioned plugin: a release still outranks an unversioned card
		{"0.11.0-rc.1", "0.11.0-rc.1"}, // a running pre-release gets its own
	} {
		got, ok, err := st.Baseline(ctx, "coraza-crs", "seed", tc.running)
		if err != nil || !ok || got.Version != tc.want {
			t.Errorf("running %q: baseline %q ok=%v err=%v, want %q", tc.running, got.Version, ok, err, tc.want)
		}
	}
	if _, ok, _ := st.Baseline(ctx, "coraza-crs", "nope", ""); ok {
		t.Error("a baseline of another suite")
	}
	if _, ok, _ := st.Baseline(ctx, "nope", "seed", ""); ok {
		t.Error("a baseline of another detector")
	}
	only := Scorecards{Dir: t.TempDir()}
	if err := only.Put(ctx, domain.Scorecard{Detector: "d", Version: "unversioned", Suite: "s", Threshold: 0.5}); err != nil {
		t.Fatal(err)
	}
	if got, ok, _ := only.Baseline(ctx, "d", "s", "1.0.0"); !ok || got.Version != "unversioned" {
		t.Errorf("an unversioned scorecard is the baseline when it is the only one: %+v %v", got, ok)
	}
}

// Every committed scorecard loads, those written before "errored" too, and the
// ids of samples that were not measured survive the file.
func TestCommittedScorecardsLoadAndErrorsRoundTrip(t *testing.T) {
	files, err := filepath.Glob("../../../bench/scorecards/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no committed scorecards: %v", err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := UnmarshalScorecard(b); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
	b, err := MarshalScorecard(domain.Scorecard{Detector: "d", Suite: "s", Samples: 3, Errors: 2, Errored: []string{"a", "b"}})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := UnmarshalScorecard(b); err != nil || got.Errors != 2 || !slices.Equal(got.Errored, []string{"a", "b"}) {
		t.Fatalf("round trip = %+v %v", got, err)
	}
}
