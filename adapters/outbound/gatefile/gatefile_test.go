package gatefile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
)

var today = time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)

func TestBaselineRoundTripIsSortedAndStable(t *testing.T) {
	fp := strings.Repeat("a", 32)
	es := []app.BaselineEntry{
		{Fingerprint: strings.Repeat("c", 32), ID: "CG-SC-001", Path: "z.pkl", SHA256: strings.Repeat("1", 64), Created: "2026-01-01"},
		{Fingerprint: fp, ID: "CG-SC-010", Path: "a.json", Created: "2026-01-01"},
		{Fingerprint: fp, ID: "CG-SC-001", Path: "a.json", Created: "2026-01-01"},
	}
	b1, err := MarshalBaseline(es)
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := MarshalBaseline([]app.BaselineEntry{es[2], es[0], es[1]})
	if string(b1) != string(b2) || !strings.HasSuffix(string(b1), "}\n") {
		t.Errorf("not stable in the order of input:\n%s\n%s", b1, b2)
	}
	got, err := ParseBaseline(b1)
	if err != nil || len(got) != 3 || got[0].ID != "CG-SC-001" || got[0].Path != "a.json" || got[2].Path != "z.pkl" {
		t.Errorf("round trip: %+v, %v", got, err)
	}
	if empty, _ := MarshalBaseline(nil); !strings.Contains(string(empty), `"findings": []`) {
		t.Errorf("an empty baseline writes null: %s", empty)
	}
}

func TestParseBaselineRefusesWhatItCannotReadExactly(t *testing.T) {
	good := `{"version":1,"findings":[{"fingerprint":"` + strings.Repeat("a", 32) + `","id":"CG-SC-001","path":"a","source":"s","message":"m","sha256":"","created":"2026-01-01"}]}`
	if _, err := ParseBaseline([]byte(good)); err != nil {
		t.Fatalf("good: %v", err)
	}
	for name, bad := range map[string]string{
		"version":      strings.Replace(good, `"version":1`, `"version":2`, 1),
		"no version":   `{"findings":[]}`,
		"unknown key":  strings.Replace(good, `"path":"a"`, `"path":"a","paths":"b"`, 1),
		"fingerprint":  strings.Replace(good, strings.Repeat("a", 32), "xyz", 1),
		"sha256":       strings.Replace(good, `"sha256":""`, `"sha256":"abc"`, 1),
		"trailing":     good + `{}`,
		"not json":     "findings: []",
		"upper digest": strings.Replace(good, `"sha256":""`, `"sha256":"`+strings.Repeat("A", 64)+`"`, 1),
	} {
		if _, err := ParseBaseline([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseExceptions(t *testing.T) {
	const entry = "  - id: CG-SC-001\n    path: models/a.pkl\n    reason: vendor model\n    owner: ml\n    expires: 2027-03-01\n"
	es, err := ParseExceptions([]byte("exceptions:\n"+entry), catalog.Default(), today)
	if err != nil || len(es) != 1 || es[0].Owner != "ml" || es[0].Fingerprint != "" {
		t.Fatalf("%+v, %v", es, err)
	}
	for name, c := range map[string]struct{ in, want string }{
		"missing owner":     {"exceptions:\n" + strings.Replace(entry, "    owner: ml\n", "", 1), "owner is required"},
		"unknown id":        {"exceptions:\n" + strings.Replace(entry, "CG-SC-001", "CG-ZZ-999", 1), "not a detection"},
		"misspelt key":      {"exceptions:\n" + entry + "    fingerprnt: abc\n", "fingerprnt"},
		"top level key":     {"exception:\n" + entry, "exception"},
		"expires too far":   {"exceptions:\n" + strings.Replace(entry, "2027-03-01", "2028-03-01", 1), "more than 366 days"},
		"path with ..":      {"exceptions:\n" + strings.Replace(entry, "models/a.pkl", "../a.pkl", 1), ".. segment"},
		"second entry only": {"exceptions:\n" + entry + strings.Replace(entry, "owner: ml", "owner: \"\"", 1), "entry 2"},
	} {
		if _, err := ParseExceptions([]byte(c.in), catalog.Default(), today); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

func TestSHA256AndCreated(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "a")
	if err := os.WriteFile(f, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := SHA256(f); got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Errorf("SHA256 = %s", got)
	}
	if SHA256(dir) != "" || SHA256(filepath.Join(dir, "none")) != "" {
		t.Error("a folder or a missing file has no digest")
	}
	if c := Created(f); len(c) != len("2006-01-02") || Created(dir+"/none") != "" {
		t.Errorf("Created = %q", c)
	}
}
