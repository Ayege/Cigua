package console

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// Every facet must be an indexed registry field, so the store counts it from
// postings (B249). An unindexed facet would read every matching record.
func TestFacetFieldsAreIndexed(t *testing.T) {
	ff, df := app.FindingFields(catalog.Default()), app.DecisionFields()
	for _, name := range facetFields[collFindings] {
		if f, ok := ff.Lookup(name); !ok || !f.Indexed {
			t.Errorf("findings facet %q: in registry %v, indexed %v", name, ok, f.Indexed)
		}
	}
	for _, name := range facetFields[collDecisions] {
		if f, ok := df.Lookup(name); !ok || !f.Indexed {
			t.Errorf("decisions facet %q: in registry %v, indexed %v", name, ok, f.Indexed)
		}
	}
	for _, want := range []string{"category", "owasp", "atlas", "route", "tool", "control", "coverage"} {
		if !slices.Contains(facetFields[collFindings], want) {
			t.Errorf("findings facets miss %q", want)
		}
	}
}

// facetData answers each requested facet field with one value. The Activity
// page also asks for its volume chart, one call per bucket from several
// goroutines, so the record of the calls is locked.
type facetData struct {
	*fakeData
	mu    sync.Mutex
	asked []string
	all   [][]string
}

func (f *facetData) Facets(_ context.Context, _ Search, fields []string) (map[string][]domain.FacetCount, error) {
	f.mu.Lock()
	f.asked = fields
	f.all = append(f.all, fields)
	f.mu.Unlock()
	out := map[string][]domain.FacetCount{}
	for _, n := range fields {
		out[n] = []domain.FacetCount{{Value: n + "-value", Count: 2}}
	}
	out["atlas"] = []domain.FacetCount{{Value: "AML.T0051", Count: 5}}
	return out, nil
}

func TestFacetsShownAndNarrowTheQuery(t *testing.T) {
	d := &facetData{fakeData: newFake()}
	_, h := newServer(t, d, Auth{LocalToken: "tok"})
	b := do(h, "GET", "/findings?q=since%3A7d", nil, cookie).Body.String()
	if !slices.Equal(d.asked, facetFields[collFindings]) {
		t.Fatalf("asked for facets %v", d.asked)
	}
	for _, want := range []string{"<summary>Category<", "<summary>MITRE ATLAS<", "<summary>OWASP LLM 2025<", "<summary>Route<",
		"<summary>Detector quality<", `q=since%3A7d&#43;atlas%3AAML.T0051`, `q=since%3A7d&#43;-atlas%3AAML.T0051`} {
		if !strings.Contains(b, want) {
			t.Errorf("findings page misses %q", want)
		}
	}
	d.all = nil
	b = do(h, "GET", "/activity?q=since%3A7d", nil, cookie).Body.String()
	// One of the calls is the page's facet menu; the others are the chart's.
	if !slices.ContainsFunc(d.all, func(f []string) bool { return slices.Equal(f, facetFields[collDecisions]) }) || !strings.Contains(b, "<summary>Event type<") || !strings.Contains(b, "<summary>Tool<") {
		t.Fatalf("decisions facets %v", d.all)
	}
}
