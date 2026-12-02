package table

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

func TestScorecard(t *testing.T) {
	var b bytes.Buffer
	err := Scorecard(&b, domain.Scorecard{Detector: "d", Suite: "seed", Samples: 3, P95: 2 * time.Millisecond,
		Detections: []domain.DetectionScore{{ID: "CG-PI-001", TP: 1, FN: 1, Precision: 1, Recall: 0.5, F1: 0.667, Misses: []string{"p2"}}},
		Mutations:  []domain.MutationScore{{Mutation: "leetspeak", Positives: 2, Recall: 0}},
		Languages:  []domain.LanguageScore{{Language: "en"}, {Language: "es", Recall: 1}},
		Sweeps: []domain.Sweep{{ID: "CG-PI-001", MaxFPR: 0.01, Found: true,
			Recommended: domain.ThresholdPoint{Threshold: 0.3, DetectionScore: domain.DetectionScore{ID: "CG-PI-001", TP: 3, FN: 1, Recall: 0.75}},
			Points: []domain.ThresholdPoint{{Threshold: 0.3, DetectionScore: domain.DetectionScore{ID: "CG-PI-001", TP: 3, FN: 1, Recall: 0.75}},
				{Threshold: 0.5, DetectionScore: domain.DetectionScore{ID: "CG-PI-001", TP: 1, FN: 3, Recall: 0.25}}}}, {ID: "CG-DLP-001", MaxFPR: 0.01}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"unversioned", "CG-PI-001", "0.667", "leetspeak", "es", "misses: [p2]", "p95 2.0ms",
		"THRESHOLD SWEEP CG-PI-001", "<- recommended", `- {id: CG-PI-001, threshold: "0.30"}`, "do not tune it"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in:\n%s", want, b.String())
		}
	}
}
