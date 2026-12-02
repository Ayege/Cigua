package table

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/thureon/thureon/core/domain"
)

func TestScorecard(t *testing.T) {
	var b bytes.Buffer
	err := Scorecard(&b, domain.Scorecard{Detector: "d", Suite: "seed", Samples: 3, P95: 2 * time.Millisecond,
		Detections: []domain.DetectionScore{{ID: "TH-PI-001", TP: 1, FN: 1, Precision: 1, Recall: 0.5, F1: 0.667, Misses: []string{"p2"}}},
		Mutations:  []domain.MutationScore{{Mutation: "leetspeak", Positives: 2, Recall: 0}},
		Languages:  []domain.LanguageScore{{Language: "en"}, {Language: "es", Recall: 1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"unversioned", "TH-PI-001", "0.667", "leetspeak", "es", "misses: [p2]", "p95 2.0ms"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in:\n%s", want, b.String())
		}
	}
}
