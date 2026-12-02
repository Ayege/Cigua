package pluginrt

import (
	"strings"
	"testing"

	"github.com/thureon/thureon/core/domain"
)

func TestLifecycleProblems(t *testing.T) {
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{{ID: "TH-PI-001", Title: "pi", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004}})
	det := func(name string) IndexEntry {
		return IndexEntry{Name: name, Kind: "Detector", Status: "reference", Tier: "supported", Owner: "x", Detections: []string{"TH-PI-001"}}
	}
	errs, _ := LifecycleProblems([]IndexEntry{det("a"), det("b")}, cat)
	if len(errs) != 0 {
		t.Fatalf("two supported plugins are allowed: %v", errs)
	}
	errs, _ = LifecycleProblems([]IndexEntry{det("a"), det("b"), det("c")}, cat)
	if len(errs) != 1 || !strings.Contains(errs[0], "at most 2") {
		t.Fatalf("a third supported plugin in a category: %v", errs)
	}
	_, warns := LifecycleProblems([]IndexEntry{{Name: "old", Status: "reference", Tier: "deprecated", Owner: "x"}}, cat)
	if len(warns) != 1 {
		t.Fatal("deprecated plugins warn")
	}
	errs, _ = LifecycleProblems([]IndexEntry{{Name: "cand", Status: "candidate"}, {Name: "t", Status: "test-only"}}, cat)
	if len(errs) != 0 {
		t.Fatalf("candidates and test-only plugins are not admitted yet: %v", errs)
	}
}
