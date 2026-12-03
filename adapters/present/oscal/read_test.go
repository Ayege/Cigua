package oscal

import (
	"strings"
	"testing"
)

func TestReadRoundTrip(t *testing.T) {
	doc, err := Render(sampleReport(), "1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	s, err := Read(doc)
	if err != nil {
		t.Fatal(err)
	}
	if s.Framework != "eu-ai-act" || s.Generated.IsZero() || !strings.Contains(s.Disclaimer, "not a certification") {
		t.Fatalf("header: %+v", s)
	}
	if s.Counts["gap"] != 1 || s.Counts["evidence"] != 1 || s.Counts["not-applicable"] != 1 || len(s.Controls) != 3 {
		t.Fatalf("counts: %v %d", s.Counts, len(s.Controls))
	}
	gap := s.Controls[0]
	if gap.Status != "gap" || gap.ID != "eu-ai-act-art-15" || !strings.Contains(gap.Detail, "risk 64") {
		t.Fatalf("gaps sort first and carry their detail: %+v", gap)
	}
	na := s.Controls[2]
	if na.ID != "eu-ai-act-art-53" || !strings.Contains(na.Detail, "gpai") || strings.HasPrefix(na.Title, "Not applicable") {
		t.Fatalf("not-applicable: %+v", na)
	}
}

func TestReadRejectsForeignDocuments(t *testing.T) {
	for _, doc := range []string{`not json`, `{"assessment-results":{"results":[]}}`,
		`{"assessment-results":{"results":[{"findings":[{"title":"x","target":{"target-id":"c1"}}]}]}}`} {
		if _, err := Read([]byte(doc)); err == nil {
			t.Fatalf("%s: want an error", doc)
		}
	}
}
