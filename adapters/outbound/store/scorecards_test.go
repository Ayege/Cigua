package store

import (
	"context"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

func TestScorecardsRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := Scorecards{Dir: t.TempDir()}
	old := domain.Scorecard{Detector: "ml", Version: "1.0", Suite: "seed", Created: time.Unix(100, 0),
		Threshold: 0.5, Samples: 10, P95: 12500 * time.Microsecond,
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
	if got.P95 != 12500*time.Microsecond || got.Detections[0].Misses[0] != "p3" || got.Mutations[0].Recall != 0.2 || got.Languages[0].Language != "es" {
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
