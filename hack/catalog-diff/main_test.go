package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ayege/cigua/catalog"
)

// mappedForTest stands in for the catalog: technique id -> detection ids.
var mappedForTest = map[string][]string{
	"AML.T0010":     {"CG-SC-001", "CG-SC-003"},
	"AML.T0051.000": {"CG-PI-001"},
	"AML.T0053":     {"CG-AG-002"},
	"AML.T0110":     {"CG-SC-006"},
}

func load(t *testing.T, name string) release {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	r, err := parseRelease(b)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return r
}

func TestDiff(t *testing.T) {
	base, latest := load(t, "atlas-base.yaml"), load(t, "atlas-latest.yaml")
	rep, err := diff(mappedForTest, "2026.11", latest, &base)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.changed() {
		t.Fatal("a new release with a removed mapped technique is not a change")
	}
	ids := func(es []entry) (out []string) {
		for _, e := range es {
			out = append(out, e.ID)
		}
		return out
	}
	for name, c := range map[string]struct{ got, want []string }{
		"removed": {ids(rep.Removed), []string{"AML.T0110"}},
		"renamed": {ids(rep.Renamed), []string{"AML.T0053"}},
		"changed": {ids(rep.Changed), []string{"AML.T0051.000"}},
		"added":   {ids(rep.Added), []string{"AML.T0149"}},
	} {
		if !slices.Equal(c.got, c.want) {
			t.Errorf("%s = %v, want %v", name, c.got, c.want)
		}
	}
	var out bytes.Buffer
	rep.write(&out)
	md := out.String()
	for _, want := range []string{
		"The catalog follows ATLAS 2026.11; the latest release is 2026.12.",
		"- `AML.T0110` `AI Agent Tool Poisoning`, mapped by CG-SC-006",
		"- `AML.T0053`: `AI Agent Tool Invocation` is now `AI Agent Tool Use` (CG-AG-002)",
		"- `AML.T0051.000` `Direct` (CG-PI-001)",
		"- `AML.T0149` `Agent Skill Poisoning @someone`",
		"catalog/atlas-aliases.yaml",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q:\n%s", want, md)
		}
	}
	// Upstream text cannot break out of its code span: no stray backtick.
	if strings.Contains(md, "`Skill`") {
		t.Errorf("a backtick from upstream reached the report:\n%s", md)
	}
}

func TestDiffUpToDate(t *testing.T) {
	base := load(t, "atlas-base.yaml")
	rep, err := diff(mappedForTest, "2026.11", base, &base)
	if err != nil {
		t.Fatal(err)
	}
	if rep.changed() {
		t.Errorf("the release the catalog follows is a change: %+v", rep)
	}
	var out bytes.Buffer
	rep.write(&out)
	if !strings.Contains(out.String(), "the latest release") {
		t.Errorf("report:\n%s", out.String())
	}
}

// Without the base release only what the latest one lacks can be said;
// the new version alone is a change.
func TestDiffWithoutBase(t *testing.T) {
	rep, err := diff(mappedForTest, "2026.11", load(t, "atlas-latest.yaml"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.changed() || len(rep.Removed) != 1 || rep.Renamed != nil || rep.Added != nil {
		t.Errorf("report = %+v", rep)
	}
}

func TestDiffRefusesTheWrongBase(t *testing.T) {
	latest := load(t, "atlas-latest.yaml")
	if _, err := diff(mappedForTest, "2026.11", latest, &latest); err == nil {
		t.Error("a base that is not the release the catalog follows was accepted")
	}
}

func TestParseReleaseRefusesBadInput(t *testing.T) {
	for _, doc := range []string{
		``,
		`collection: {version: '2026.11'}`,
		`techniques: {AML.T0010: {name: x}}`,
		`{collection: {version: 'latest'}, techniques: {AML.T0010: {name: x}}}`,
		`{collection: {version: '2026.11'}, techniques: {T0010: {name: x}}}`,
		`{collection: {version: '2026.11'}, techniques: {AML.T0010: {name: ''}}}`,
		`[1, 2]`,
	} {
		if _, err := parseRelease([]byte(doc)); err == nil {
			t.Errorf("%q accepted", doc)
		}
	}
}

// The real catalog: every technique it maps is listed with its detections.
func TestMappedFromTheCatalog(t *testing.T) {
	m := mapped(catalog.Default())
	if got := m["AML.T0110"]; !slices.Contains(got, "CG-SC-006") {
		t.Errorf("AML.T0110 -> %v, want CG-SC-006 among them", got)
	}
	for id, dets := range m {
		if !catalog.IsATLASID(id) || len(dets) == 0 || !slices.IsSorted(dets) {
			t.Errorf("%s -> %v", id, dets)
		}
	}
}

func TestRun(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"-print-version"}, &out, &errb); code != 0 || strings.TrimSpace(out.String()) != catalog.ATLASVersion() {
		t.Errorf("-print-version: exit %d, %q", code, out.String())
	}
	out.Reset()
	if code := run([]string{"-atlas", filepath.Join("testdata", "atlas-latest.yaml")}, &out, &errb); code != 3 {
		t.Errorf("a newer release: exit %d, want 3\n%s%s", code, out.String(), errb.String())
	}
	if code := run([]string{"-atlas", filepath.Join("testdata", "missing.yaml")}, &out, &errb); code != 2 {
		t.Errorf("a missing file: exit %d, want 2", code)
	}
	if code := run(nil, &out, &errb); code != 2 {
		t.Errorf("no flags: exit %d, want 2", code)
	}
}
