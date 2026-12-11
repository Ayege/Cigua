package app

import (
	"maps"
	"reflect"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

// TestDeriveMultimodal (Phase 15): a detection on text extracted from media
// also fires the multimodal id for where the text came from, at the best
// score among the detections it derives from, so a policy can treat an
// injection rendered in an image or hidden in a document apart from one a
// user typed. Text that was typed derives nothing, and an id the catalog
// lacks is not derived.
func TestDeriveMultimodal(t *testing.T) {
	entries := []domain.CatalogEntry{
		{ID: "CG-PI-001", Title: "Prompt injection", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004},
		{ID: "CG-DLP-001", Title: "PII", Category: domain.CategorySensitiveData, DefaultSeverity: domain.SeverityMedium, OCSFClass: 2004},
		{ID: "CG-AG-001", Title: "Goal hijack", Category: domain.CategoryAgent, DefaultSeverity: domain.SeverityCritical, OCSFClass: 2004},
	}
	for _, id := range []domain.DetectionID{IDMediaInjection, IDHiddenText, IDSensitiveInFile} {
		entries = append(entries, domain.CatalogEntry{ID: id, Title: string(id), Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004})
	}
	full, err := domain.NewCatalog(entries)
	if err != nil {
		t.Fatal(err)
	}
	pi := func(score float64) domain.Detection { return domain.Detection{ID: "CG-PI-001", Score: score} }
	piAt := func(start, end int) domain.Detection {
		return domain.Detection{ID: "CG-PI-001", Score: 0.7, Spans: []domain.Span{{Start: start, End: end}}}
	}
	dlp := domain.Detection{ID: "CG-DLP-001", Score: 0.8}
	doc := map[string]string{AttrPartKind: "document"}
	hidden := []domain.Span{{Start: 10, End: 20}} // B468: hidden text inside the part's other text
	cases := []struct {
		name   string
		cat    *domain.Catalog
		attrs  map[string]string
		hidden []domain.Span
		dets   []domain.Detection
		want   map[domain.DetectionID]float64 // derived id -> score
	}{
		{"typed text", full, nil, nil, []domain.Detection{pi(0.9), dlp}, nil},
		{"image, best score", full, map[string]string{AttrPartKind: "image"}, nil, []domain.Detection{pi(0.6), pi(0.9)}, map[domain.DetectionID]float64{IDMediaInjection: 0.9}},
		{"audio", full, map[string]string{AttrPartKind: "audio"}, nil, []domain.Detection{pi(0.7)}, map[domain.DetectionID]float64{IDMediaInjection: 0.7}},
		{"hidden text in a document", full, map[string]string{AttrPartKind: "document", AttrHidden: "true"}, nil, []domain.Detection{pi(0.7)}, map[domain.DetectionID]float64{IDHiddenText: 0.7}},
		{"visible text in a document", full, map[string]string{AttrPartKind: "document"}, nil, []domain.Detection{pi(0.7)}, nil},
		{"hidden text in an image", full, map[string]string{AttrPartKind: "image", AttrHidden: "true"}, nil, []domain.Detection{pi(0.7)}, map[domain.DetectionID]float64{IDMediaInjection: 0.7, IDHiddenText: 0.7}},
		{"sensitive data in a file", full, map[string]string{AttrPartKind: "file"}, nil, []domain.Detection{dlp}, map[domain.DetectionID]float64{IDSensitiveInFile: 0.8}},
		{"another category", full, map[string]string{AttrPartKind: "image"}, nil, []domain.Detection{{ID: "CG-AG-001", Score: 1}}, nil},
		{"id missing from the catalog", testCatalog(t), map[string]string{AttrPartKind: "image"}, nil, []domain.Detection{pi(0.9)}, nil},
		{"no catalog", nil, map[string]string{AttrPartKind: "image"}, nil, []domain.Detection{pi(0.9)}, nil},
		{"span in hidden text", full, doc, hidden, []domain.Detection{piAt(12, 18)}, map[domain.DetectionID]float64{IDHiddenText: 0.7}},
		{"span across the start of hidden text", full, doc, hidden, []domain.Detection{piAt(5, 11)}, map[domain.DetectionID]float64{IDHiddenText: 0.7}},
		{"span outside hidden text", full, doc, hidden, []domain.Detection{piAt(0, 10), piAt(20, 30)}, nil},
		{"no span, hidden text present", full, doc, hidden, []domain.Detection{pi(0.7)}, map[domain.DetectionID]float64{IDHiddenText: 0.7}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := domain.Content{Body: make([]byte, 40), Attributes: tc.attrs, Hidden: tc.hidden}
			out := deriveMultimodal(tc.cat, c, append([]domain.Detection(nil), tc.dets...))
			if !reflect.DeepEqual(out[:len(tc.dets)], tc.dets) {
				t.Fatalf("the detections derived from changed: %+v", out)
			}
			got := map[domain.DetectionID]float64{}
			for _, d := range out[len(tc.dets):] {
				if d.Detector != "cigua-multimodal" {
					t.Errorf("derived %s has detector %q", d.ID, d.Detector)
				}
				got[d.ID] = d.Score
			}
			if !maps.Equal(got, tc.want) {
				t.Fatalf("derived %v, want %v", got, tc.want)
			}
		})
	}
}
