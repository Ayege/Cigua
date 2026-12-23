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
// under its exact name with status reference; a rejected one carries the
// index's note; a candidate, test-only or unpublished one is listed but not
// admitted; no index admits nothing.
func TestNotAdmitted(t *testing.T) {
	index := []IndexEntry{{Name: "ml-detectors", Status: StatusReference}, {Name: "presidio", Status: "candidate"},
		{Name: "toy-detector", Status: "test-only"}, {Name: "cloud-guardrails", Status: "unpublished", Note: "Content leaves the cluster."},
		{Name: "nostatus"},
		{Name: "llm-guard", Status: StatusRejected, Note: "Last release 0.3.16\n  on 2025-05-19."}, {Name: "bare", Status: StatusRejected}}
	listed := func(status string) string {
		return "listed in the plugin index as " + status + ", not reference (Cigua admits only the reference plugins it ships, signs and scores)"
	}
	for name, want := range map[string]string{
		"ml-detectors":     "",
		"presidio":         listed("candidate"),
		"toy-detector":     listed("test-only"),
		"cloud-guardrails": listed("unpublished"),
		"nostatus":         listed("no status"),
		"llm-guard":        "rejected by the plugin index: Last release 0.3.16 on 2025-05-19.",
		"bare":             "rejected by the plugin index",
		"ML-Detectors":     NotInIndex, // another case is another plugin, as for scorecards
		"ml-detectors2":    NotInIndex, // a name that extends an admitted one
		"ml":               NotInIndex, // a prefix of one
		"":                 NotInIndex,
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

// The repository's index loads with its rejected entries' reasons, every
// rejected detector names why, and only the reference detectors (the ones
// Cigua ships, signs and scores) are admitted.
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
	for _, e := range index {
		if e.Kind != "Detector" {
			continue
		}
		if admitted := NotAdmitted(index, e.Name) == ""; admitted != (e.Status == StatusReference) {
			t.Errorf("%s (status %s): admitted %v", e.Name, e.Status, admitted)
		}
	}
	for _, name := range []string{"ml-detectors", "coraza-crs"} {
		if why := NotAdmitted(index, name); why != "" {
			t.Errorf("the shipped detector %s is not admitted: %s", name, why)
		}
	}
	for _, name := range []string{"toy-detector", "presidio", "granite-guardian", "nemo-guardrails", "cloud-guardrails"} {
		if why := NotAdmitted(index, name); !strings.HasPrefix(why, "listed in the plugin index as ") {
			t.Errorf("%s is admitted, or not listed: %q", name, why)
		}
	}
}
