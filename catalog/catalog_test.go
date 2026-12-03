package catalog

import (
	"os"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

func TestDefault(t *testing.T) {
	c := Default()
	if len(c.All()) < 30 {
		t.Fatalf("catalog too small: %d", len(c.All()))
	}
	e, ok := c.Lookup("CG-PI-001")
	if !ok || e.DefaultSeverity != domain.SeverityHigh || e.OCSFClass != 2004 {
		t.Fatalf("unexpected CG-PI-001: %+v", e)
	}
	valid := map[int]bool{2002: true, 2003: true, 2004: true}
	for _, e := range c.All() {
		if !valid[e.OCSFClass] {
			t.Errorf("%s: unexpected OCSF class %d", e.ID, e.OCSFClass)
		}
		if !strings.HasPrefix(string(e.ID), "CG-") {
			t.Errorf("%s: ids must start with CG-", e.ID)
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

// docs/providers.md names every provider in catalog/providers.yaml (ADR-0037).
func TestProvidersDocumented(t *testing.T) {
	doc, err := os.ReadFile("../docs/providers.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range Providers() {
		if !strings.Contains(string(doc), "`"+p.ID+"`") {
			t.Errorf("provider %s is not in docs/providers.md", p.ID)
		}
	}
}

func TestMatchPath(t *testing.T) {
	for _, c := range []struct {
		pat, path string
		want      bool
	}{
		{"*/chat/completions", "/v1/chat/completions", true},
		{"*/threads/*/messages", "/v1/threads/t1/messages", true},
		{"*/threads/*/messages", "/v1/messages", false},
		{"*:generatecontent", "/v1beta/models/g:generatecontent", true},
		{"*/model/*/converse", "/model/m/converse-stream", false},
	} {
		if got := MatchPath(c.pat, c.path); got != c.want {
			t.Errorf("MatchPath(%q, %q) = %v", c.pat, c.path, got)
		}
	}
	if _, err := ParseProviders([]byte("providers:\n- {id: x, name: X, format: nope, auth: none}\n")); err == nil {
		t.Error("unknown format accepted")
	}
}
