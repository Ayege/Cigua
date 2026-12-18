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

// B540: each result carries the security-severity of its own finding, since
// an imported finding (CG-EXT-001 from Kubescape or a SARIF import) has its
// own severity, not the rule's catalog default, and a reader that takes a
// result's value before its rule's (Importer) should get it. A finding below
// its rule's default that the 0-10 scale cannot name (info) gets 0.0, not
// the rule's value. Every value reads back as the finding's severity in
// Importer. GitHub documents the property on rules only.
func TestRenderResultSecuritySeverity(t *testing.T) {
	cat, err := domain.NewCatalog([]domain.CatalogEntry{
		{ID: "CG-T-HIGH", Category: domain.CategoryPosture, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2003},
		{ID: "CG-T-INFO", Category: domain.CategoryPosture, DefaultSeverity: domain.SeverityInfo, OCSFClass: 2003},
	})
	if err != nil {
		t.Fatal(err)
	}
	var fs []domain.Finding
	want := map[string]any{}
	for _, tc := range []struct {
		rule domain.DetectionID
		sev  domain.Severity
		want any
	}{
		{"CG-T-HIGH", domain.SeverityCritical, "9.5"},
		{"CG-T-HIGH", domain.SeverityHigh, "8.0"},
		{"CG-T-HIGH", domain.SeverityMedium, "5.5"},
		{"CG-T-HIGH", domain.SeverityLow, "3.0"},
		{"CG-T-HIGH", domain.SeverityInfo, "0.0"},
		{"CG-T-INFO", domain.SeverityInfo, nil},
		{"CG-T-INFO", domain.SeverityCritical, "9.5"},
	} {
		loc := string(tc.rule) + "-" + tc.sev.String()
		fs = append(fs, domain.Finding{DetectionID: tc.rule, Severity: tc.sev, Resource: domain.Resource{Location: loc}})
		want[loc] = tc.want
	}
	b, err := Render(fs, cat, "1")
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Results []struct {
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b, &log); err != nil {
		t.Fatal(err)
	}
	if len(log.Runs[0].Results) != len(want) {
		t.Fatalf("%d results, want %d", len(log.Runs[0].Results), len(want))
	}
	for _, r := range log.Runs[0].Results {
		loc := r.Locations[0].PhysicalLocation.ArtifactLocation.URI
		got, has := r.Properties["security-severity"]
		if w := want[loc]; got != w || has != (w != nil) {
			t.Errorf("%s: security-severity %v (set %v), want %v", loc, got, has, w)
		}
	}
	// Read back without Cigua's own severity property, so the score decides.
	for _, tc := range []struct {
		score any
		want  domain.Severity
	}{{"9.5", domain.SeverityCritical}, {"8.0", domain.SeverityHigh}, {"5.5", domain.SeverityMedium}, {"3.0", domain.SeverityLow}, {"0.0", domain.SeverityInfo}} {
		if got := severity(result{Properties: properties{SecuritySeverity: tc.score}}, rule{Properties: properties{SecuritySeverity: "1.0"}}); got != tc.want {
			t.Errorf("score %v reads back as %s, want %s", tc.score, got, tc.want)
		}
	}
}
