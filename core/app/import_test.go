package app

import (
	"context"
	"errors"
	"fmt"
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
		trust    bool // the operator passed --trust-ids (B617)
		want     domain.DetectionID
		severity domain.Severity
		title    string
	}{
		"rule id in the catalog, ids trusted": {in: ports.ImportedFinding{RuleID: "CG-SC-001", Finding: domain.Finding{Severity: domain.SeverityLow}}, trust: true,
			want: "CG-SC-001", severity: domain.SeverityLow, title: "Pickle"},
		"tag in the catalog, ids trusted": {in: ports.ImportedFinding{RuleID: "python.pickle.load", Tags: []string{"security", "CG-NOPE-001", "CG-SC-001"},
			Finding: domain.Finding{Title: "pickle.load on untrusted data"}}, trust: true,
			want: "CG-SC-001", severity: domain.SeverityCritical, title: "pickle.load on untrusted data"},
		// B617: by default a log never says which Cigua detection a finding is.
		"rule id in the catalog": {in: ports.ImportedFinding{RuleID: "CG-SC-001", Finding: domain.Finding{Severity: domain.SeverityLow}},
			want: DetectionImported, severity: domain.SeverityLow, title: "CG-SC-001"},
		"tag in the catalog": {in: ports.ImportedFinding{RuleID: "python.pickle.load", Tags: []string{"security", "CG-NOPE-001", "CG-SC-001"},
			Finding: domain.Finding{Title: "pickle.load on untrusted data"}},
			want: DetectionImported, severity: domain.SeverityMedium, title: "pickle.load on untrusted data"},
		"no catalog id": {in: ports.ImportedFinding{RuleID: "B301", Tags: []string{"security"}, Finding: domain.Finding{Severity: domain.SeverityHigh}},
			want: DetectionImported, severity: domain.SeverityHigh, title: "B301"},
		"no catalog id and no severity": {in: ports.ImportedFinding{RuleID: "B302", Finding: domain.Finding{Title: "marshal.loads"}},
			want: DetectionImported, severity: domain.SeverityMedium, title: "marshal.loads"},
		"a source the tool claims is replaced": {in: ports.ImportedFinding{RuleID: "CG-PI-001", Finding: domain.Finding{Source: "guard"}}, trust: true,
			want: "CG-PI-001", severity: domain.SeverityHigh, title: "Prompt injection"},
		// B617: a log whose tool is named Cigua is as unsigned as any other.
		"a forged id from a tool named Cigua": {in: ports.ImportedFinding{RuleID: "CG-AG-006", Tool: "Cigua", Finding: domain.Finding{Severity: domain.SeverityCritical}},
			want: DetectionImported, severity: domain.SeverityCritical, title: "CG-AG-006"},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.in.Tool == "" {
				tc.in.Tool = "bandit\x1b[2J"
			}
			uc := &ImportFindings{Importer: importerOf(tc.in), Catalog: cat, Clock: fakes.Clock{T: t0}, IDs: &fakes.IDGen{}, TrustIDs: tc.trust}
			fs, err := uc.Import(context.Background(), strings.NewReader(""))
			if err != nil || len(fs) != 1 {
				t.Fatalf("got %+v, %v", fs, err)
			}
			f := fs[0]
			if f.DetectionID != tc.want || f.Severity != tc.severity || f.Title != tc.title {
				t.Errorf("got %s %s %q, want %s %s %q", f.DetectionID, f.Severity, f.Title, tc.want, tc.severity, tc.title)
			}
			if !strings.HasPrefix(f.Source, "import/test/") || (tc.in.Tool == "Cigua") != (f.Source == "import/test/Cigua") || f.Attributes["rule_id"] != tc.in.RuleID {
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

// B530: a hardening finding (the importer sets the posture category, as the
// Kubescape reader does) with no catalog id takes DetectionImportedPosture, a
// compliance finding (OCSF 2003), not the vulnerability class of
// DetectionImported. Another tool's finding keeps DetectionImported, and a
// catalog without the posture id falls back to it rather than to an id the
// catalog does not hold.
func TestImportedHardeningFindingsAreCompliance(t *testing.T) {
	both := append(testCatalog(t).All(),
		domain.CatalogEntry{ID: DetectionImported, Title: "Imported", Category: domain.CategorySupplyChain, DefaultSeverity: domain.SeverityMedium, OCSFClass: 2002},
		domain.CatalogEntry{ID: DetectionImportedPosture, Title: "Imported hardening", Category: domain.CategoryPosture, DefaultSeverity: domain.SeverityMedium, OCSFClass: 2003})
	withBoth, err := domain.NewCatalog(both)
	if err != nil {
		t.Fatal(err)
	}
	withoutPosture, err := domain.NewCatalog(both[:len(both)-1])
	if err != nil {
		t.Fatal(err)
	}
	posture := domain.Finding{Category: domain.CategoryPosture}
	for name, tc := range map[string]struct {
		cat  *domain.Catalog
		in   ports.ImportedFinding
		want domain.DetectionID
	}{
		"posture category, no catalog id":           {withBoth, ports.ImportedFinding{RuleID: "C-0057", Finding: posture}, DetectionImportedPosture},
		"posture category, a tag that is not an id": {withBoth, ports.ImportedFinding{RuleID: "C-0057", Tags: []string{"CG-NOPE-001"}, Finding: posture}, DetectionImportedPosture},
		"no category (SARIF)":                       {withBoth, ports.ImportedFinding{RuleID: "B301"}, DetectionImported},
		"another category":                          {withBoth, ports.ImportedFinding{RuleID: "B301", Finding: domain.Finding{Category: domain.CategorySupplyChain}}, DetectionImported},
		// A hostile report whose control id or tag is a catalog id does not
		// pass its finding off as a native detection.
		"posture category, a rule id in the catalog":   {withBoth, ports.ImportedFinding{RuleID: "CG-PI-001", Finding: posture}, DetectionImportedPosture},
		"posture category, a tag in the catalog":       {withBoth, ports.ImportedFinding{RuleID: "C-0057", Tags: []string{"CG-PI-001"}, Finding: posture}, DetectionImportedPosture},
		"posture category, catalog id, no CG-EXT-002":  {withoutPosture, ports.ImportedFinding{RuleID: "CG-PI-001", Finding: posture}, DetectionImported},
		"no category, a rule id in the catalog (B617)": {withBoth, ports.ImportedFinding{RuleID: "CG-PI-001"}, DetectionImported},
		"posture category, catalog without the id":     {withoutPosture, ports.ImportedFinding{RuleID: "C-0057", Finding: posture}, DetectionImported},
	} {
		for _, trust := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, trust %v", name, trust), func(t *testing.T) {
				uc := &ImportFindings{Importer: importerOf(tc.in), Catalog: tc.cat, Clock: fakes.Clock{T: t0}, IDs: &fakes.IDGen{}, TrustIDs: trust}
				fs, err := uc.Import(context.Background(), strings.NewReader(""))
				if err != nil || len(fs) != 1 {
					t.Fatalf("got %+v, %v", fs, err)
				}
				want := tc.want
				if trust && want == DetectionImported && tc.in.Finding.Category != domain.CategoryPosture && tc.in.RuleID == "CG-PI-001" {
					want = "CG-PI-001" // --trust-ids keeps the id a log names (B617)
				}
				if fs[0].DetectionID != want {
					t.Errorf("detection %s, want %s", fs[0].DetectionID, want)
				}
				if fs[0].Title != "C-0057" && tc.in.RuleID == "C-0057" {
					t.Errorf("title %q: the catalog title would say only %q", fs[0].Title, "imported")
				}
			})
		}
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

// B533: an imported text is capped on every field (the remediation too) and
// loses its format characters: a bidirectional override or isolate, a
// zero-width or tag character reorders or hides what an operator reads in a
// finding table. A location a Kubernetes object gives, with a long name, is
// not cut before FindingsOnAssets joins it to its asset.
func TestImportedTextsAreClean(t *testing.T) {
	bidi := "\u202e" // right-to-left override
	zw := "\u200b"   // zero width space
	tag := "\U000e0041"
	long := strings.Repeat("y", 3000)
	in := ports.ImportedFinding{RuleID: "R" + zw + "1", Tool: "to" + bidi + "ol",
		Finding: domain.Finding{Title: "ti" + bidi + "tle", Message: "mes" + zw + "sage\nline two" + tag, Remediation: long + bidi,
			Evidence: long, Resource: domain.Resource{Kind: "Dep" + zw, Name: "na" + bidi + "me", Location: "ns/dep/na" + zw + "me"},
			Attributes: map[string]string{"k" + bidi: "v" + zw}}}
	uc := &ImportFindings{Importer: importerOf(in), Catalog: testCatalog(t), Clock: fakes.Clock{T: t0}, IDs: &fakes.IDGen{}}
	fs, err := uc.Import(context.Background(), strings.NewReader(""))
	if err != nil || len(fs) != 1 {
		t.Fatalf("got %+v, %v", fs, err)
	}
	f := fs[0]
	for name, v := range map[string]string{"title": f.Title, "message": f.Message, "remediation": f.Remediation, "evidence": f.Evidence,
		"source": f.Source, "kind": f.Resource.Kind, "name": f.Resource.Name, "location": f.Resource.Location, "rule_id": f.Attributes["rule_id"]} {
		if strings.ContainsAny(v, bidi+zw+tag) {
			t.Errorf("%s keeps a format character: %q", name, v)
		}
	}
	for k, v := range f.Attributes {
		if strings.ContainsAny(k+v, bidi+zw) {
			t.Errorf("attribute %q=%q keeps a format character", k, v)
		}
	}
	if len(f.Remediation) > domain.MaxTextBytes || len(f.Evidence) > domain.MaxFieldBytes {
		t.Errorf("remediation %d bytes, evidence %d bytes: not capped", len(f.Remediation), len(f.Evidence))
	}
	if f.Title != "title" || f.Message != "message\nline two" || f.Resource.Location != "ns/dep/name" || f.Attributes["k"] != "v" {
		t.Errorf("texts changed beyond the format characters: %+v", f)
	}
}

func TestImportedLongLocationStillJoinsItsAsset(t *testing.T) {
	name := strings.Repeat("n", 253) // a Kubernetes name is at most 253 bytes
	loc := ObjectLocation("team-a", "Deployment", name)
	if len(loc) <= 256 {
		t.Fatalf("setup: location is %d bytes", len(loc))
	}
	in := ports.ImportedFinding{RuleID: "C-0017", Finding: domain.Finding{Title: "C-0017", Resource: domain.Resource{Kind: "Deployment", Name: name, Location: loc}}}
	uc := &ImportFindings{Importer: importerOf(in), Catalog: testCatalog(t), Clock: fakes.Clock{T: t0}, IDs: &fakes.IDGen{}}
	fs, err := uc.Import(context.Background(), strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	asset := domain.Asset{ID: "agent-1", Kind: domain.AssetAgent, Name: name, Location: loc}
	if kept, dropped := FindingsOnAssets(fs, []domain.Asset{asset}); len(kept) != 1 || dropped != 0 {
		t.Fatalf("a finding on an object with a long name was left out: kept %d, dropped %d (location %d bytes)", len(kept), dropped, len(fs[0].Resource.Location))
	}
	// An asset whose location holds a character the finding lost still joins
	// it, and two assets cut to the same text do not shift a finding to the
	// wrong one: the first stays the one used (as for equal locations).
	odd := domain.Asset{ID: "a2", Kind: domain.AssetAgent, Name: "x", Location: "ns/deployment/a\u200bb"}
	f := domain.Finding{Resource: domain.Resource{Location: "ns/deployment/ab"}}
	if kept, _ := FindingsOnAssets([]domain.Finding{f}, []domain.Asset{odd}); len(kept) != 1 {
		t.Fatalf("the cleaned location did not join the asset it names")
	}
}

// B533 audit: cleaning and capping must not make two assets one. A finding on
// "ns/deployment/ab" stays on that asset when another, listed first, differs
// from it only by a zero-width space; and two locations past the text bound
// that share its first MaxTextBytes do not give one's finding to the other.
func TestFindingsOnAssetsKeepsCleanedLocationsApart(t *testing.T) {
	odd := domain.Asset{ID: "odd", Kind: domain.AssetAgent, Location: "ns/deployment/a\u200bb"}
	written := domain.Asset{ID: "real", Kind: domain.AssetAgent, Location: "ns/deployment/ab"}
	f := domain.Finding{Resource: domain.Resource{Location: "ns/deployment/ab"}}
	if kept, _ := FindingsOnAssets([]domain.Finding{f}, []domain.Asset{odd, written}); len(kept) != 1 || kept[0].Attributes[AttrAssetID] != "real" {
		t.Fatalf("the finding joined %v, want the asset at its location as written", kept)
	}
	prefix := strings.Repeat("p", domain.MaxTextBytes)
	a := domain.Asset{ID: "a", Kind: domain.AssetAgent, Location: prefix + "/a"}
	b := domain.Asset{ID: "b", Kind: domain.AssetAgent, Location: prefix + "/b"}
	in := ports.ImportedFinding{RuleID: "R1", Finding: domain.Finding{Title: "t", Resource: domain.Resource{Location: b.Location}}}
	uc := &ImportFindings{Importer: importerOf(in), Catalog: testCatalog(t), Clock: fakes.Clock{T: t0}, IDs: &fakes.IDGen{}}
	fs, err := uc.Import(context.Background(), strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	if kept, dropped := FindingsOnAssets(fs, []domain.Asset{a, b}); len(kept) != 0 || dropped != 1 {
		t.Fatalf("a finding whose location was cut joined %v; a cut location names no one asset", kept)
	}
}
