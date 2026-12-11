package sarif

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

var _ ports.FindingImporter = Importer{}

// B282: a third-party SARIF log is read result by result: the rule comes
// from ruleId, rule.id or the rule index (in the driver or a tool
// extension), the tags from the rule and the result, the severity from
// Cigua's own property, GitHub's security-severity or the level, and the
// file from the location or the run artifact it points to. Results that are
// no problem (kind pass, suppressed and accepted, absent from the baseline)
// are left out.
func TestImportThirdPartySARIF(t *testing.T) {
	b, err := os.ReadFile("testdata/third-party.sarif")
	if err != nil {
		t.Fatal(err)
	}
	got, err := Importer{}.Import(context.Background(), bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		tool, rule, title, msg, loc string
		line                        int
		sev                         domain.Severity
		tags                        string
	}
	want := []row{
		{"Bandit", "B301", "Pickle can execute code on load", "pickle.load on a downloaded file", "src/load.py", 12, domain.SeverityHigh, "security,CG-SC-001"},
		{"Bandit", "B105", "hardcoded_password_string", "Possible hardcoded password", "src/config.py", 0, domain.SeverityMedium, ""},
		{"Bandit", "B101", "Use of assert detected", "assert", "src/app.py", 3, domain.SeverityLow, "CG-CODE-001"},
		{"Bandit", "B101", "Use of assert detected", "under review", "", 0, domain.SeverityMedium, ""},
		{"CodeQL", "py/unsafe-deserialization", "Deserialization of user-controlled data", "Unsafe deserialization depends on a user-provided value",
			"app/main.py", 7, domain.SeverityCritical, "security"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d findings, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		g := got[i]
		r := row{g.Tool, g.RuleID, g.Finding.Title, g.Finding.Message, g.Finding.Resource.Location, g.Finding.Resource.Line, g.Finding.Severity, strings.Join(g.Tags, ",")}
		if r != w || (w.loc != "" && g.Finding.Resource.Kind != "file") {
			t.Errorf("finding %d: got %+v (kind %q), want %+v", i, r, g.Finding.Resource.Kind, w)
		}
	}
}

// Cigua's own SARIF reads back to the same detections, severities and places.
func TestImportCiguaSARIF(t *testing.T) {
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{{ID: "CG-SC-004", Title: "Risky MCP server configuration", Category: domain.CategorySupplyChain, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2002}})
	in := []domain.Finding{
		{DetectionID: "CG-SC-004", Severity: domain.SeverityCritical, Message: "shell server", Source: "agent-config-scanner", Resource: domain.Resource{Location: ".mcp.json", Line: 4}},
		{DetectionID: "CG-SC-004", Severity: domain.SeverityInfo, Title: "Risky MCP server configuration", Resource: domain.Resource{Location: "a/.mcp.json"}},
	}
	b, err := Render(in, cat, "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	got, err := Importer{}.Import(context.Background(), bytes.NewReader(b))
	if err != nil || len(got) != 2 {
		t.Fatalf("got %+v, %v", got, err)
	}
	for i, f := range in {
		g := got[i]
		if g.RuleID != string(f.DetectionID) || g.Finding.Severity != f.Severity || g.Finding.Resource.Location != f.Resource.Location ||
			g.Finding.Resource.Line != f.Resource.Line || g.Tool != "Cigua" {
			t.Errorf("finding %d: got %+v, want %+v", i, g, f)
		}
	}
}

// The log is untrusted input: a version other than 2.1.0, a document that
// is not SARIF or has data after it, a log over the size cap and one with
// more results than the cap are refused.
func TestImportRefusesBadLogs(t *testing.T) {
	bytesCap, resultsCap := maxLogBytes, maxResults
	maxLogBytes, maxResults = 200, 2
	t.Cleanup(func() { maxLogBytes, maxResults = bytesCap, resultsCap })
	result := `{"ruleId":"x","message":{"text":"m"}}`
	results := func(n int) string {
		return `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}},"results":[` + strings.TrimSuffix(strings.Repeat(result+",", n), ",") + `]}]}`
	}
	if got, err := (Importer{}).Import(context.Background(), strings.NewReader(results(2))); err != nil || len(got) != 2 {
		t.Fatalf("a log at the caps: %+v, %v", got, err)
	}
	for name, doc := range map[string]string{
		"version 2.0.0":    `{"version":"2.0.0","runs":[]}`,
		"no version":       `{"runs":[]}`,
		"not JSON":         `<sarif/>`,
		"trailing data":    `{"version":"2.1.0","runs":[]} {}`,
		"over the size":    `{"version":"2.1.0","runs":[],"x":"` + strings.Repeat("a", 200) + `"}`,
		"too many results": results(3),
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := (Importer{}).Import(context.Background(), strings.NewReader(doc)); err == nil {
				t.Fatalf("accepted (%d findings)", len(got))
			}
		})
	}
}
