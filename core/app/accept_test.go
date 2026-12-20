package app

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

func TestBaselineKnown(t *testing.T) {
	digests := map[string]string{"a.pkl": "aa", "b.pkl": "bb", "gone": ""}
	b := NewBaselineKnown([]BaselineEntry{
		{Fingerprint: "f1", SHA256: "aa"}, {Fingerprint: "f1", SHA256: "aa"},
		{Fingerprint: "f2", SHA256: "bb"},
		{Fingerprint: "f3", SHA256: ""},
	}, func(file string) string { return digests[file] })
	take := func(fp, file, wantKnown, wantNote string) {
		t.Helper()
		if k, n := b.Take(fp, file); k != wantKnown || n != wantNote {
			t.Errorf("Take(%s, %s) = %q, %q; want %q, %q", fp, file, k, n, wantKnown, wantNote)
		}
	}
	take("f1", "a.pkl", KnownBaseline, "")
	take("f1", "a.pkl", KnownBaseline, "")
	// A third occurrence is more than the baseline counts.
	take("f1", "a.pkl", "", NoteOverCount)
	// The same fingerprint in a file with other bytes is a changed file.
	take("f2", "a.pkl", "", NoteFileChanged)
	take("f2", "b.pkl", KnownBaseline, "")
	take("f2", "b.pkl", "", NoteOverCount)
	// A fingerprint the baseline never held says nothing.
	take("f9", "a.pkl", "", "")
	// A file that cannot be read is never accepted, even by an entry that
	// was written without a digest.
	take("f3", "gone", "", NoteFileChanged)
}

func TestExistingKnownCountsPerFingerprint(t *testing.T) {
	e := NewExistingKnown([]string{"f1", "f1", "f2"})
	for i, want := range []string{KnownExisting, KnownExisting, ""} {
		if k, _ := e.Take("f1", "x"); k != want {
			t.Errorf("take %d of f1 = %q, want %q", i, k, want)
		}
	}
	if k, _ := e.Take("f3", "x"); k != "" {
		t.Errorf("f3 was not at the revision: %q", k)
	}
}

func TestValidateExceptions(t *testing.T) {
	today := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	ok := Exception{ID: "CG-SC-001", Path: "models/a.pkl", Reason: "vendor model, reviewed", Owner: "ml-platform", Expires: "2027-03-01"}
	with := func(f func(*Exception)) Exception { e := ok; f(&e); return e }
	if err := ValidateExceptions([]Exception{ok, with(func(e *Exception) { e.Fingerprint = strings.Repeat("a", 32) })}, testCatalog(t), today); err != nil {
		t.Fatalf("a complete exception is refused: %v", err)
	}
	for name, c := range map[string]struct {
		e    Exception
		want string
	}{
		"no id":               {with(func(e *Exception) { e.ID = "" }), "id is required"},
		"unknown id":          {with(func(e *Exception) { e.ID = "CG-NOPE-999" }), "not a detection of the catalog"},
		"no path":             {with(func(e *Exception) { e.Path = "" }), "path is required"},
		"absolute path":       {with(func(e *Exception) { e.Path = "/etc/model.pkl" }), "absolute"},
		"windows drive":       {with(func(e *Exception) { e.Path = `C:\m.pkl` }), "absolute"},
		"backslash":           {with(func(e *Exception) { e.Path = `models\a.pkl` }), "backslash"},
		"parent segment":      {with(func(e *Exception) { e.Path = "models/../../a.pkl" }), ".. segment"},
		"parent first":        {with(func(e *Exception) { e.Path = "../a.pkl" }), ".. segment"},
		"glob":                {with(func(e *Exception) { e.Path = "models/*.pkl" }), "wildcard"},
		"not clean":           {with(func(e *Exception) { e.Path = "./models/a.pkl" }), "clean form"},
		"double slash":        {with(func(e *Exception) { e.Path = "models//a.pkl" }), "clean form"},
		"bad fingerprint":     {with(func(e *Exception) { e.Fingerprint = "abc" }), "fingerprint"},
		"no reason":           {with(func(e *Exception) { e.Reason = " " }), "reason is required"},
		"no owner":            {with(func(e *Exception) { e.Owner = "" }), "owner is required"},
		"no expires":          {with(func(e *Exception) { e.Expires = "" }), "expires is required"},
		"expires not a date":  {with(func(e *Exception) { e.Expires = "2027-3-1" }), "YYYY-MM-DD"},
		"expires impossible":  {with(func(e *Exception) { e.Expires = "2027-02-30" }), "YYYY-MM-DD"},
		"expires too far":     {with(func(e *Exception) { e.Expires = "2027-12-22" }), "more than 366 days"},
		"expires way too far": {with(func(e *Exception) { e.Expires = "9999-12-31" }), "more than 366 days"},
	} {
		err := ValidateExceptions([]Exception{ok, c.e}, testCatalog(t), today)
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "entry 2") {
			t.Errorf("%s: error %v, want one naming entry 2 and %q", name, err, c.want)
		}
	}
	// 366 days after today is the last day allowed, and a date in the past
	// is accepted here: the gate says it expired.
	for _, d := range []string{"2027-12-21", "2025-01-01"} {
		if err := ValidateExceptions([]Exception{with(func(e *Exception) { e.Expires = d })}, testCatalog(t), today); err != nil {
			t.Errorf("expires %s: %v", d, err)
		}
	}
}

func gateInputOf(t *testing.T, uc *ScanArtifact, tgt ports.ScanTarget) (map[string]any, ScanReport) {
	t.Helper()
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleCIGate: gatePolicy}}
	uc.Policy = pol
	rep, err := uc.Scan(context.Background(), domain.DefaultProfile(), tgt)
	if err != nil {
		t.Fatal(err)
	}
	return pol.Calls[0].Input, rep
}

func TestScanNamesFindingsForTheGate(t *testing.T) {
	sc := &fakes.Scanners{Refs: []ports.ScannerRef{{Name: "pickle"}}, Results: map[string][]domain.Finding{"pickle": {
		{DetectionID: "CG-SC-001", Message: "os.system", Resource: domain.Resource{Location: "/work/repo/m/a.pkl", Line: 3}},
		{DetectionID: "CG-SC-001", Message: "os.system", Resource: domain.Resource{Location: "/work/repo/m/b.pkl"}},
	}}}
	known := NewExistingKnown([]string{domain.Fingerprint("CG-SC-001", "m/a.pkl", "pickle", "os.system")})
	ex := Exception{ID: "CG-SC-001", Path: "m/b.pkl", Reason: "r", Owner: "o", Expires: "2027-01-01"}
	uc := &ScanArtifact{Scanners: sc, Catalog: testCatalog(t), Clock: fakes.Clock{T: t0}, IDs: &fakes.IDGen{}, Known: known, Exceptions: []Exception{ex}, Since: "main"}
	in, rep := gateInputOf(t, uc, ports.ScanTarget{Kind: "path", Ref: "/work/repo"})
	if in["date"] != "2026-12-01" || in["since"] != "main" || len(in["exceptions"].([]any)) != 1 {
		t.Errorf("date, since or exceptions missing: %v", in)
	}
	got := map[string]map[string]any{}
	for _, f := range in["findings"].([]any) {
		m := f.(map[string]any)
		got[m["path"].(string)] = m
	}
	if got["m/a.pkl"]["known"] != KnownExisting || got["m/b.pkl"]["known"] != "" {
		t.Errorf("known: %v", got)
	}
	if got["m/a.pkl"]["fingerprint"] != domain.Fingerprint("CG-SC-001", "m/a.pkl", "pickle", "os.system") || len(rep.Marks) != 2 {
		t.Errorf("fingerprint: %v, marks %+v", got["m/a.pkl"], rep.Marks)
	}
}

// A scan of a registry reference names its findings by the reference, so the
// same model is the same finding whichever temporary folder it was fetched to.
func TestScanFingerprintIgnoresWhereAFetchedArtifactLies(t *testing.T) {
	sc := &fakes.Scanners{Refs: []ports.ScannerRef{{Name: "pickle"}}, Results: map[string][]domain.Finding{"pickle": {
		{DetectionID: "CG-SC-001", Message: "m", Resource: domain.Resource{Location: "/tmp/fetch-1/w/model.bin"}}}}}
	uc := &ScanArtifact{Scanners: sc, Catalog: testCatalog(t), Clock: fakes.Clock{T: t0}, IDs: &fakes.IDGen{}}
	_, rep := gateInputOf(t, uc, ports.ScanTarget{Kind: "path", Ref: "/tmp/fetch-1", Origin: "hf://acme/m@abc"})
	if rep.Marks[0].Path != "w/model.bin" || rep.Marks[0].Fingerprint != domain.Fingerprint("CG-SC-001", "w/model.bin", "pickle", "m") {
		t.Errorf("%+v", rep.Marks[0])
	}
}

// Two roots that hold the same file name give the files two names, and so two
// fingerprints: an exception for one does not cover the other.
func TestScanNamesFilesByTheirPlaceUnderThePrefix(t *testing.T) {
	sc := &fakes.Scanners{Refs: []ports.ScannerRef{{Name: "pickle"}}, Results: map[string][]domain.Finding{"pickle": {
		{DetectionID: "CG-SC-001", Message: "m", Resource: domain.Resource{Location: "AGENTS.md"}}}}}
	uc := &ScanArtifact{Scanners: sc, Catalog: testCatalog(t), Clock: fakes.Clock{T: t0}, IDs: &fakes.IDGen{}}
	_, a := gateInputOf(t, uc, ports.ScanTarget{Kind: "path", Ref: "services/a", Root: "AGENTS.md", Cwd: "/r/services/a", PathPrefix: "services/a"})
	_, b := gateInputOf(t, uc, ports.ScanTarget{Kind: "path", Ref: "services/b", Root: "AGENTS.md", Cwd: "/r/services/b", PathPrefix: "services/b"})
	if a.Marks[0].Path != "services/a/AGENTS.md" || b.Marks[0].Path != "services/b/AGENTS.md" || a.Marks[0].Fingerprint == b.Marks[0].Fingerprint {
		t.Errorf("a %+v, b %+v", a.Marks[0], b.Marks[0])
	}
	// With no prefix the name is relative to the root, as before.
	_, c := gateInputOf(t, uc, ports.ScanTarget{Kind: "path", Ref: "/x", Root: "/x"})
	if c.Marks[0].Path != "AGENTS.md" {
		t.Errorf("%+v", c.Marks[0])
	}
}

func TestScanWithoutAcceptanceSendsNone(t *testing.T) {
	sc := &fakes.Scanners{Refs: []ports.ScannerRef{{Name: "pickle"}}, Results: map[string][]domain.Finding{"pickle": {
		{DetectionID: "CG-SC-001", Resource: domain.Resource{Location: "a.pkl"}}}}}
	uc := &ScanArtifact{Scanners: sc, Catalog: testCatalog(t), Clock: fakes.Clock{T: t0}, IDs: &fakes.IDGen{}}
	in, rep := gateInputOf(t, uc, ports.ScanTarget{Kind: "path", Ref: "."})
	f := in["findings"].([]any)[0].(map[string]any)
	if f["known"] != "" || f["note"] != "" || len(in["exceptions"].([]any)) != 0 || in["since"] != "" || rep.Marks[0].Known != "" {
		t.Errorf("nothing was accepted, yet: %v", in)
	}
}

func TestEitherStopsAtTheFirstThatAccepts(t *testing.T) {
	b := NewBaselineKnown([]BaselineEntry{{Fingerprint: "f1", SHA256: "aa"}}, func(string) string { return "bb" })
	e := NewExistingKnown([]string{"f1", "f2"})
	k := Either{b, e}
	// The baseline holds f1 for other bytes, and the revision had f1.
	if got, note := k.Take("f1", "x"); got != KnownExisting || note != "" {
		t.Errorf("f1: %q %q", got, note)
	}
	// Neither accepts the second f1: the baseline's reason is kept.
	if got, note := k.Take("f1", "x"); got != "" || note != NoteFileChanged {
		t.Errorf("f1 again: %q %q", got, note)
	}
	if got, _ := k.Take("f2", "x"); got != KnownExisting {
		t.Errorf("f2: %q", got)
	}
}
