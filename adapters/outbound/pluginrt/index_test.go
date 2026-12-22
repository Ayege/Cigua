package pluginrt

import (
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

func TestLifecycleProblems(t *testing.T) {
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{{ID: "CG-PI-001", Title: "pi", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004}})
	det := func(name string) IndexEntry {
		return IndexEntry{Name: name, Kind: "Detector", Status: "reference", Tier: "supported", Owner: "x", Detections: []string{"CG-PI-001"}}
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

// NotAdmitted (ADR-0079): a plugin is admitted only when the index lists it
// under its exact name with a status other than rejected; a rejected one
// carries the index's note; no index admits nothing.
func TestNotAdmitted(t *testing.T) {
	index := []IndexEntry{{Name: "ml-detectors", Status: "reference"}, {Name: "presidio", Status: "candidate"},
		{Name: "llm-guard", Status: StatusRejected, Note: "Last release 0.3.16\n  on 2025-05-19."}, {Name: "bare", Status: StatusRejected}}
	for name, want := range map[string]string{
		"ml-detectors":  "",
		"presidio":      "",
		"llm-guard":     "rejected by the plugin index: Last release 0.3.16 on 2025-05-19.",
		"bare":          "rejected by the plugin index",
		"ML-Detectors":  NotInIndex, // another case is another plugin, as for scorecards
		"ml-detectors2": NotInIndex, // a name that extends an admitted one
		"ml":            NotInIndex, // a prefix of one
		"":              NotInIndex,
	} {
		if got := NotAdmitted(index, name); got != want {
			t.Errorf("%q: %q, want %q", name, got, want)
		}
	}
	if NotAdmitted(nil, "ml-detectors") != NoIndex || NotAdmitted([]IndexEntry{}, "ml-detectors") != NotInIndex {
		t.Error("no index read admits nothing; an empty index lists nothing")
	}
	c := Config{Plugins: []PluginSpec{{Name: "ml-detectors"}, {Name: "mine"}}}
	MarkAdmission(&c, index)
	if c.Plugins[0].NotAdmitted != "" || c.Plugins[1].NotAdmitted != NotInIndex {
		t.Errorf("MarkAdmission: %+v", c.Plugins)
	}
}

// The repository's index loads with its rejected entries' reasons, and
// every rejected detector names why.
func TestRepositoryIndexRejections(t *testing.T) {
	index, err := LoadIndex("../../../plugins/index.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"llm-guard", "llamafirewall", "llama-guard"} {
		if why := NotAdmitted(index, name); !strings.HasPrefix(why, "rejected by the plugin index: ") {
			t.Errorf("%s: %q", name, why)
		}
	}
	if NotAdmitted(index, "ml-detectors") != "" || NotAdmitted(index, "coraza-crs") != "" {
		t.Error("the shipped detectors are admitted")
	}
}
