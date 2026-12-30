package sarif

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
)

// A rule carries GitHub's security-severity on its 0-10 scale. GitHub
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

// Each result carries the security-severity of its own finding, since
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

// A baseline or --new-since marks each result unchanged or new, an exception
// is an accepted external suppression with its reason, and the new
// fingerprint is a key of its own: GitHub tracks an alert by cigua/v1, whose
// value must not change.
func TestRenderAnnotations(t *testing.T) {
	cat, err := domain.NewCatalog([]domain.CatalogEntry{{ID: "CG-T-1", Category: domain.CategoryPosture, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2003}})
	if err != nil {
		t.Fatal(err)
	}
	fs := []domain.Finding{
		{ID: "a", DetectionID: "CG-T-1", Severity: domain.SeverityHigh, Source: "s", Resource: domain.Resource{Location: "f", Line: 3}},
		{ID: "b", DetectionID: "CG-T-1", Severity: domain.SeverityHigh, Source: "s", Resource: domain.Resource{Location: "g"}},
		{ID: "c", DetectionID: "CG-T-1", Severity: domain.SeverityHigh, Source: "s", Resource: domain.Resource{Location: "h"}},
	}
	b, err := RenderWith(fs, cat, "1", map[string]Annotation{
		"a": {Fingerprint: "fa", State: StateUnchanged},
		"b": {Fingerprint: "fb", State: StateNew, Suppression: "vendor model (owner ml, until 2027-03-01)"},
		"c": {Fingerprint: "fc"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Results []struct {
				BaselineState       string            `json:"baselineState"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
				Suppressions        []map[string]any  `json:"suppressions"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b, &log); err != nil {
		t.Fatal(err)
	}
	r := log.Runs[0].Results
	if r[0].BaselineState != "unchanged" || r[1].BaselineState != "new" || r[2].BaselineState != "" {
		t.Errorf("baselineState: %q %q %q", r[0].BaselineState, r[1].BaselineState, r[2].BaselineState)
	}
	if r[0].PartialFingerprints["cigua/v1"] != "CG-T-1:f:3:s" || r[0].PartialFingerprints["cigua/fingerprint/v1"] != "fa" {
		t.Errorf("fingerprints: %v", r[0].PartialFingerprints)
	}
	if len(r[0].Suppressions) != 0 || len(r[1].Suppressions) != 1 || r[1].Suppressions[0]["kind"] != "external" ||
		r[1].Suppressions[0]["status"] != "accepted" || r[1].Suppressions[0]["justification"] != "vendor model (owner ml, until 2027-03-01)" {
		t.Errorf("suppressions: %v %v", r[0].Suppressions, r[1].Suppressions)
	}
	// Without annotations the output is what it was.
	plain, _ := Render(fs, cat, "1")
	if strings.Contains(string(plain), "baselineState") || strings.Contains(string(plain), "suppressions") || strings.Contains(string(plain), "cigua/fingerprint") {
		t.Errorf("a plain render has annotations:\n%s", plain)
	}
}

// GitHub ranks an alert by its rule's security-severity, so a finding whose
// severity is not the catalog's is under a rule of its own for that severity.
// The rule of the catalog severity keeps the detection id, its alerts keep
// their identity, and the fingerprints name the detection whatever the rule
// is called. Reading the log back gives the same detections.
func TestRenderRulePerSeverity(t *testing.T) {
	cat, err := domain.NewCatalog([]domain.CatalogEntry{
		{ID: "CG-T-HIGH", Title: "A high one", Category: domain.CategoryPosture, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2003},
		{ID: "CG-T-LOW", Title: "A low one", Category: domain.CategoryPosture, DefaultSeverity: domain.SeverityLow, OCSFClass: 2003},
	})
	if err != nil {
		t.Fatal(err)
	}
	var fs []domain.Finding
	for i, f := range []struct {
		id  domain.DetectionID
		sev domain.Severity
	}{
		{"CG-T-HIGH", domain.SeverityCritical}, {"CG-T-HIGH", domain.SeverityHigh}, {"CG-T-HIGH", domain.SeverityInfo},
		{"CG-T-HIGH", domain.SeverityCritical}, {"CG-T-HIGH", domain.SeverityUnknown}, {"CG-T-LOW", domain.SeverityMedium},
	} {
		fs = append(fs, domain.Finding{ID: strconv.Itoa(i), DetectionID: f.id, Severity: f.sev, Source: "s", Message: "m",
			Resource: domain.Resource{Location: "f" + strconv.Itoa(i), Line: 2}})
	}
	b, err := RenderWith(fs, cat, "1", map[string]Annotation{"0": {Fingerprint: "fp0", State: StateUnchanged, Suppression: "reviewed"}})
	if err != nil {
		t.Fatal(err)
	}
	var log logFile
	if err := json.Unmarshal(b, &log); err != nil {
		t.Fatal(err)
	}
	var got []string
	rules := log.Runs[0].Tool.Driver.Rules
	for _, ru := range rules {
		score, _ := ru.Properties.SecuritySeverity.(string)
		got = append(got, ru.ID+" "+score+" "+ru.ShortDescription.Text)
	}
	want := []string{
		"CG-T-HIGH 8.0 A high one",
		"CG-T-HIGH.critical 9.5 A high one",
		"CG-T-HIGH.info  A high one",
		"CG-T-LOW.medium 5.5 A low one",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("rules %q\nwant %q", got, want)
	}
	for i, r := range log.Runs[0].Results {
		wantID := []string{"CG-T-HIGH.critical", "CG-T-HIGH", "CG-T-HIGH.info", "CG-T-HIGH.critical", "CG-T-HIGH", "CG-T-LOW.medium"}[i]
		if *r.RuleID != wantID || rules[*r.RuleIndex].ID != wantID {
			t.Errorf("result %d: rule %q at index %d (%q), want %q", i, *r.RuleID, *r.RuleIndex, rules[*r.RuleIndex].ID, wantID)
		}
		v1 := fmt.Sprintf("%s:f%d:2:s", fs[i].DetectionID, i)
		if r.PartialFingerprints["cigua/v1"] != v1 {
			t.Errorf("result %d: cigua/v1 %q, want %q", i, r.PartialFingerprints["cigua/v1"], v1)
		}
	}
	if r := log.Runs[0].Results[0]; r.PartialFingerprints["cigua/fingerprint/v1"] != "fp0" || r.BaselineState != StateUnchanged || len(r.Suppressions) != 1 {
		t.Errorf("annotations of a split result: %+v", r)
	}
	// The suppressed result is not imported; the rest read back as they were.
	found, err := (&app.ImportFindings{Importer: Importer{}, Catalog: cat, Clock: fakes.Clock{}, IDs: &fakes.IDGen{}, TrustIDs: true}).
		Import(context.Background(), bytes.NewReader(b))
	if err != nil || len(found) != len(fs)-1 {
		t.Fatalf("imported %d findings, %v", len(found), err)
	}
	for _, g := range found {
		i, _ := strconv.Atoi(strings.TrimPrefix(g.Resource.Location, "f"))
		if g.DetectionID != fs[i].DetectionID || g.Attributes["rule_id"] != string(fs[i].DetectionID) {
			t.Errorf("finding %d reads back as %s (rule_id %s), want %s", i, g.DetectionID, g.Attributes["rule_id"], fs[i].DetectionID)
		}
		if fs[i].Severity != domain.SeverityUnknown && g.Severity != fs[i].Severity {
			t.Errorf("finding %d reads back at %s, want %s", i, g.Severity, fs[i].Severity)
		}
	}
}

// The detection property renames a rule only to the start of its own id: a
// log cannot use it to give a rule of its own another detection's name.
func TestImportDetectionProperty(t *testing.T) {
	for rule, want := range map[string]string{
		"CG-T-1.critical": "CG-T-1",
		"CG-T-1":          "CG-T-1",
		"B301":            "B301",
		"CG-T-12.low":     "CG-T-12.low",
		"xCG-T-1.low":     "xCG-T-1.low",
	} {
		doc := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t","rules":[{"id":"` + rule +
			`","properties":{"detection":"CG-T-1"}}]}},"results":[{"ruleId":"` + rule + `","message":{"text":"m"}}]}]}`
		got, err := Importer{}.Import(context.Background(), strings.NewReader(doc))
		if err != nil || len(got) != 1 || got[0].RuleID != want {
			t.Errorf("rule %s: %+v, %v, want rule id %s", rule, got, err, want)
		}
	}
}
