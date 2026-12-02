package app

import (
	"testing"

	"github.com/thureon/thureon/core/domain"
)

func TestComputeCoverage(t *testing.T) {
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{
		{ID: "TH-PI-001", Title: "pi", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004},
		{ID: "TH-PI-003", Title: "ipi", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityCritical, OCSFClass: 2004},
		{ID: "TH-AG-002", Title: "tool", Category: domain.CategoryAgent, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004},
		{ID: "TH-DLP-001", Title: "pii", Category: domain.CategorySensitiveData, DefaultSeverity: domain.SeverityMedium, OCSFClass: 2004},
		{ID: "TH-PI-004", Title: "media", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004},
		{ID: "TH-POS-001", Title: "posture", Category: domain.CategoryPosture, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2003},
	})
	targets := domain.QualityTargets{ByCategory: map[domain.Category]domain.QualityTarget{
		"prompt_injection": {MinF1: 0.9, MaxFPR: 0.01}, "sensitive_data": {MinRecall: 0.95, MaxFPR: 0.02}, "default": {MinF1: 0.85, MaxFPR: 0.02}},
		Internal: map[string]bool{"seed": true}}
	card := func(det, ver, suite string, id domain.DetectionID, f1, recall, fpr float64) domain.Scorecard {
		return domain.Scorecard{Detector: det, Version: ver, Suite: suite, Detections: []domain.DetectionScore{{ID: id, F1: f1, Recall: recall, FPR: fpr}}}
	}
	rep := ComputeCoverage(CoverageInput{
		Catalog: cat, Profile: domain.DefaultProfile(), Targets: targets,
		Sources: []CoverageSource{{Name: "ml", Version: "0.2.0", IDs: []domain.DetectionID{"TH-PI-001", "TH-PI-003", "TH-DLP-001"}}},
		Scorecards: []domain.Scorecard{
			card("ml", "0.2.0", "seed", "TH-PI-001", 0.97, 0.95, 0),     // internal: good
			card("ml", "0.2.0", "external", "TH-PI-001", 0.54, 0.37, 0), // external: bad, and external wins
			card("ml", "0.1.0", "seed", "TH-PI-003", 0.99, 1, 0),        // stale version
			card("ml", "0.2.0", "seed", "TH-DLP-001", 0.98, 0.97, 0.01), // internal only, meets target
		},
		Deterministic: map[domain.DetectionID]string{"TH-AG-002": "policy"},
		Unresolved:    map[domain.DetectionID]string{"TH-PI-004": "no extractor"},
	})
	got := map[domain.DetectionID]CoverageRow{}
	for _, r := range rep.Rows {
		got[r.ID] = r
	}
	if _, ok := got["TH-POS-001"]; ok {
		t.Fatal("posture ids are not coverage targets")
	}
	if r := got["TH-PI-001"]; r.Status != CovBelowTarget || r.Suite != "external" || r.InternalOnly {
		t.Fatalf("external suites decide: %+v", r)
	}
	if r := got["TH-PI-003"]; r.Status != CovBelowTarget || !r.Stale {
		t.Fatalf("a stale scorecard is below target: %+v", r)
	}
	if r := got["TH-DLP-001"]; r.Status != CovCovered || !r.InternalOnly {
		t.Fatalf("covered, labeled internal only: %+v", r)
	}
	if got["TH-AG-002"].Status != CovDeterministic || got["TH-PI-004"].Status != CovNotCovered {
		t.Fatalf("deterministic and unresolved: %+v", rep.Rows)
	}
	var pos020, pos021 int
	for _, f := range rep.Findings {
		switch f.DetectionID {
		case IDDetectionOnly:
			pos020++
		case IDNotCovered:
			pos021++
		}
	}
	// TH-PI-003 is critical with no deterministic control; three ids are not covered or below target.
	if pos020 != 1 || pos021 != 3 {
		t.Fatalf("findings: 020=%d 021=%d", pos020, pos021)
	}
	qi := &QualityIndex{Catalog: cat, Scorecards: []domain.Scorecard{card("ml", "0.2.0", "external", "TH-PI-001", 0.54, 0.37, 0)}, Targets: targets,
		Versions: func(string) string { return "0.2.0" }}
	if q, ok := qi.Quality("ml", "TH-PI-001"); !ok || q.Status != CovBelowTarget || q.Recall != 0.37 {
		t.Fatalf("runtime quality: %+v %v", q, ok)
	}
	if _, ok := qi.Quality("none", "TH-PI-001"); !ok {
		t.Fatal("an unmeasured detector still reports (status unmeasured)")
	}
}
