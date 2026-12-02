package catalog

import (
	"strings"
	"testing"

	"github.com/thureon/thureon/core/domain"
)

func TestDefault(t *testing.T) {
	c := Default()
	if len(c.All()) < 30 {
		t.Fatalf("catalog too small: %d", len(c.All()))
	}
	e, ok := c.Lookup("TH-PI-001")
	if !ok || e.DefaultSeverity != domain.SeverityHigh || e.OCSFClass != 2004 {
		t.Fatalf("unexpected TH-PI-001: %+v", e)
	}
	valid := map[int]bool{2002: true, 2003: true, 2004: true}
	for _, e := range c.All() {
		if !valid[e.OCSFClass] {
			t.Errorf("%s: unexpected OCSF class %d", e.ID, e.OCSFClass)
		}
		if !strings.HasPrefix(string(e.ID), "TH-") {
			t.Errorf("%s: ids must start with TH-", e.ID)
		}
	}
}

func TestParseRejectsBadInput(t *testing.T) {
	for _, src := range []string{
		"detections: [{id: X, title: t, category: c, severity: nope, ocsf_class: 2004}]",
		"detections: [{id: X, title: t, category: c, severity: high, ocsf_class: 2004}, {id: X, title: t, category: c, severity: high, ocsf_class: 2004}]",
		"detections: [{id: X, unknown_field: 1}]",
	} {
		if _, err := Parse([]byte(src)); err == nil {
			t.Errorf("Parse(%q) succeeded, want error", src)
		}
	}
}

func TestAIPackages(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range AIPackages() {
		if p.Name == "" || seen[p.Key()] {
			t.Fatalf("empty or duplicate watchlist entry %q", p.Key())
		}
		seen[p.Key()] = true
	}
	if !seen["PyPI/langchain-community"] || !seen["npm/@modelcontextprotocol/sdk"] {
		t.Fatal("watchlist misses core AI packages")
	}
}
