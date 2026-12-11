package app

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

// B282: an imported finding takes the first catalog id its tool names (the
// rule id, then its tags), or DetectionImported, and always says it was
// imported, so it cannot pass for one of Cigua's own detectors.
func TestImportFindings(t *testing.T) {
	cat, err := domain.NewCatalog(append(testCatalog(t).All(),
		domain.CatalogEntry{ID: DetectionImported, Title: "Imported", Category: domain.CategorySupplyChain, DefaultSeverity: domain.SeverityMedium, OCSFClass: 2002}))
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		in       ports.ImportedFinding
		want     domain.DetectionID
		severity domain.Severity
		title    string
	}{
		"rule id in the catalog": {in: ports.ImportedFinding{RuleID: "CG-SC-001", Finding: domain.Finding{Severity: domain.SeverityLow}},
			want: "CG-SC-001", severity: domain.SeverityLow, title: "Pickle"},
		"tag in the catalog": {in: ports.ImportedFinding{RuleID: "python.pickle.load", Tags: []string{"security", "CG-NOPE-001", "CG-SC-001"},
			Finding: domain.Finding{Title: "pickle.load on untrusted data"}},
			want: "CG-SC-001", severity: domain.SeverityCritical, title: "pickle.load on untrusted data"},
		"no catalog id": {in: ports.ImportedFinding{RuleID: "B301", Tags: []string{"security"}, Finding: domain.Finding{Severity: domain.SeverityHigh}},
			want: DetectionImported, severity: domain.SeverityHigh, title: "B301"},
		"no catalog id and no severity": {in: ports.ImportedFinding{RuleID: "B302", Finding: domain.Finding{Title: "marshal.loads"}},
			want: DetectionImported, severity: domain.SeverityMedium, title: "marshal.loads"},
		"a source the tool claims is replaced": {in: ports.ImportedFinding{RuleID: "CG-PI-001", Finding: domain.Finding{Source: "guard"}},
			want: "CG-PI-001", severity: domain.SeverityHigh, title: "Prompt injection"},
	} {
		t.Run(name, func(t *testing.T) {
			tc.in.Tool = "bandit\x1b[2J"
			uc := &ImportFindings{Importer: importerOf(tc.in), Catalog: cat, Clock: fakes.Clock{T: t0}, IDs: &fakes.IDGen{}}
			fs, err := uc.Import(context.Background(), strings.NewReader(""))
			if err != nil || len(fs) != 1 {
				t.Fatalf("got %+v, %v", fs, err)
			}
			f := fs[0]
			if f.DetectionID != tc.want || f.Severity != tc.severity || f.Title != tc.title {
				t.Errorf("got %s %s %q, want %s %s %q", f.DetectionID, f.Severity, f.Title, tc.want, tc.severity, tc.title)
			}
			if f.Source != "import/test/bandit\ufffd[2J" || f.Attributes["rule_id"] != tc.in.RuleID {
				t.Errorf("source %q, attributes %v: want import/test/ and the tool (capped), and the rule id", f.Source, f.Attributes)
			}
			if f.ID == "" || !f.Time.Equal(t0) || f.Action != domain.ActionFlag || f.Category == "" {
				t.Errorf("id, time, action and category are filled in: %+v", f)
			}
		})
	}
	uc := &ImportFindings{Importer: importerOf(), Catalog: cat, Clock: fakes.Clock{T: t0}, IDs: &fakes.IDGen{}}
	uc.Importer.(*testImporter).err = errors.New("not SARIF")
	if _, err := uc.Import(context.Background(), strings.NewReader("")); err == nil {
		t.Fatal("an importer error is the import's error")
	}
}

type testImporter struct {
	out []ports.ImportedFinding
	err error
}

func importerOf(fs ...ports.ImportedFinding) *testImporter { return &testImporter{out: fs} }

func (i *testImporter) Format() string { return "test" }
func (i *testImporter) Import(context.Context, io.Reader) ([]ports.ImportedFinding, error) {
	return i.out, i.err
}
