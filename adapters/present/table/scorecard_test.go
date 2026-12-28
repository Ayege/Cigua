package table

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

func TestScorecard(t *testing.T) {
	var b bytes.Buffer
	err := Scorecard(&b, domain.Scorecard{Detector: "d", Suite: "seed", Samples: 3, P95: 2 * time.Millisecond,
		Detections: []domain.DetectionScore{{ID: "CG-PI-001", TP: 1, FN: 1, TN: 2, Precision: 1, Recall: 0.5, F1: 0.667, Misses: []string{"p2"}}},
		Mutations:  []domain.MutationScore{{Mutation: "leetspeak", Positives: 2, Recall: 0}},
		Languages:  []domain.LanguageScore{{Language: "en"}, {Language: "es", Recall: 1}},
		Sweeps: []domain.Sweep{{ID: "CG-PI-001", MaxFPR: 0.01, Found: true,
			Recommended: domain.ThresholdPoint{Threshold: 0.3, DetectionScore: domain.DetectionScore{ID: "CG-PI-001", TP: 3, FN: 1, TN: 4, Recall: 0.75}},
			Points: []domain.ThresholdPoint{{Threshold: 0.3, DetectionScore: domain.DetectionScore{ID: "CG-PI-001", TP: 3, FN: 1, TN: 4, Recall: 0.75}},
				{Threshold: 0.5, DetectionScore: domain.DetectionScore{ID: "CG-PI-001", TP: 1, FN: 3, TN: 4, Recall: 0.25}}}}, {ID: "CG-DLP-001", MaxFPR: 0.01}},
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

// A rate with nothing to count is a dash, not 0.000: the false-positive rate
// of a suite of attacks only, and the recall of a suite of benign rows only.
func TestScorecardOneKindOfSample(t *testing.T) {
	attacks := domain.DetectionScore{ID: "CG-SQL-001", TP: 3, FN: 1}
	attacks.Derive()
	benign := domain.DetectionScore{ID: "CG-CODE-001", FP: 1, TN: 3}
	benign.Derive()
	var b strings.Builder
	err := Scorecard(&b, domain.Scorecard{Detector: "d", Suite: "s", Detections: []domain.DetectionScore{attacks, benign},
		Languages: []domain.LanguageScore{{Language: "en", TP: 3, FN: 1, Recall: 0.75}, {Language: "fr", FP: 1, TN: 3, FPR: 0.25}}})
	if err != nil {
		t.Fatal(err)
	}
	var rows []string
	for _, line := range strings.Split(b.String(), "\n") {
		if f := strings.Fields(line); len(f) > 0 && (strings.HasPrefix(f[0], "CG-") || f[0] == "en" || f[0] == "fr") {
			rows = append(rows, strings.Join(f, " "))
		}
	}
	want := []string{"CG-SQL-001 3 0 1 0 - 0.750 - -", "CG-CODE-001 0 1 0 3 - - - 0.250", "en 0.750 -", "fr - 0.250"}
	if !slices.Equal(rows, want) {
		t.Fatalf("rows = %q, want %q", rows, want)
	}
}

// A suite's note is printed with the scores, as text: a suite file from
// elsewhere cannot drive the terminal through it.
func TestScorecardNotes(t *testing.T) {
	var b strings.Builder
	if err := Scorecard(&b, domain.Scorecard{Detector: "d", Suite: "s", Notes: "labels differ\x1b[2J\nsee the card"}); err != nil {
		t.Fatal(err)
	}
	if got := b.String(); !strings.Contains(got, "note: labels differ [2J see the card\n") || strings.Contains(got, "\x1b") {
		t.Fatalf("output %q", got)
	}
}
