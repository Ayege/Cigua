package sarif

import (
	"encoding/json"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

// B491: a rule carries GitHub's security-severity on its 0-10 scale. GitHub
// reads 3.9 or less as low and has no info level, so an info rule carries
// none and GitHub shows its results by level (note); every other severity
// reads back as itself in GitHub and in Importer.
func TestRenderSecuritySeverity(t *testing.T) {
	want := map[domain.Severity]any{
		domain.SeverityInfo:     nil,
		domain.SeverityLow:      "3.0",
		domain.SeverityMedium:   "5.5",
		domain.SeverityHigh:     "8.0",
		domain.SeverityCritical: "9.5",
	}
	var entries []domain.CatalogEntry
	var fs []domain.Finding
	for s := range want {
		id := domain.DetectionID("CG-T-" + s.String())
		entries = append(entries, domain.CatalogEntry{ID: id, Category: domain.CategoryPosture, DefaultSeverity: s, OCSFClass: 2003})
		fs = append(fs, domain.Finding{DetectionID: id, Severity: s, Resource: domain.Resource{Location: "f"}})
	}
	cat, err := domain.NewCatalog(entries)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Render(fs, cat, "1")
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string         `json:"id"`
						Properties map[string]any `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b, &log); err != nil {
		t.Fatal(err)
	}
	rules := log.Runs[0].Tool.Driver.Rules
	if len(rules) != len(want) {
		t.Fatalf("%d rules, want %d", len(rules), len(want))
	}
	for _, ru := range rules {
		e, _ := cat.Lookup(domain.DetectionID(ru.ID))
		got, has := ru.Properties["security-severity"]
		if w := want[e.DefaultSeverity]; got != w || has != (w != nil) {
			t.Errorf("%s rule: security-severity %v (set %v), want %v", e.DefaultSeverity, got, has, w)
		}
		if v, ok := score(got); ok && e.DefaultSeverity != domain.SeverityInfo && severity(result{}, rule{Properties: properties{SecuritySeverity: v}}) != e.DefaultSeverity {
			t.Errorf("%s rule: security-severity %v reads back as another severity", e.DefaultSeverity, got)
		}
	}
}
