package pluginrt

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/domain"
)

func TestReadsInAPluginsFile(t *testing.T) {
	c, err := ParseConfig("p.yaml", []byte(`
plugins:
  - name: mine
    kind: Scanner
    command: [mine]
    reads:
      - {extensions: [.tflite]}
      - {extensions: [.bin], content: [pickle, archive]}
`))
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewProcessScanners(c.OfKind("Scanner"))
	if err != nil {
		t.Fatal(err)
	}
	r := s.Scanners()[0].Reads
	if len(r) != 2 || r[0].Extensions[0] != ".tflite" || !slices.Equal(r[1].Content, []string{"pickle", "archive"}) {
		t.Errorf("reads %+v", r)
	}
}

func TestReadsThatCouldNotNameAFileAreRefused(t *testing.T) {
	for name, y := range map[string]string{
		"a pattern":         "reads: [{extensions: ['*']}]",
		"an unknown kind":   "reads: [{extensions: [.bin], content: [pickel]}]",
		"upper case":        "reads: [{extensions: [.PKL]}]",
		"nothing":           "reads: [{}]",
		"on a detector":     "kind: Detector\n    endpoint: 127.0.0.1:1\n    reads: [{extensions: [.pkl]}]",
		"an unknown field":  "reads: [{extensions: [.pkl], glob: ['*.pkl']}]",
		"extensions in one": "reads: [{extensions: ['.pkl,.bin']}]",
	} {
		kind := "kind: Scanner\n    command: [x]\n    "
		if strings.HasPrefix(y, "kind:") {
			kind = ""
		}
		_, err := ParseConfig("p.yaml", []byte("plugins:\n  - name: x\n    "+kind+y+"\n"))
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The reference pickle scanner ships its claims: a plugins file that names
// its executable without them, as the example does, reads the same files.
func TestTheReferencePickleScannerShipsItsClaims(t *testing.T) {
	for _, c := range []Config{BuiltinConfig(), mustParse(t, "plugins:\n  - {name: pickle, kind: Scanner, command: [/usr/local/bin/cigua-pickle-scanner], kinds: [model]}\n")} {
		s, err := NewProcessScanners(c.OfKind("Scanner"))
		if err != nil {
			t.Fatal(err)
		}
		var reads []domain.ReadClaim
		for _, r := range s.Scanners() {
			if r.Name == "pickle" {
				reads = r.Reads
			}
		}
		if len(reads) == 0 {
			t.Fatalf("the pickle scanner claims nothing: %+v", s.Scanners())
		}
	}
	// A scanner that declares its own does not inherit.
	c := mustParse(t, "plugins:\n  - {name: pickle, kind: Scanner, command: [cigua-pickle-scanner], reads: [{extensions: [.pkl]}]}\n")
	s, _ := NewProcessScanners(c.OfKind("Scanner"))
	if r := s.Scanners()[0].Reads; len(r) != 1 {
		t.Errorf("reads %+v", r)
	}
	// The agent-config scanner reads no model file, and an image or another
	// command claims only what it states.
	for _, spec := range []string{"{name: agent-config, kind: Scanner, command: [cigua-agent-config-scanner]}", "{name: modelscan, kind: Scanner, image: cigua/modelscan}"} {
		s, _ := NewProcessScanners(mustParse(t, "plugins:\n  - "+spec+"\n").OfKind("Scanner"))
		if r := s.Scanners()[0].Reads; len(r) != 0 {
			t.Errorf("%s: reads %+v", spec, r)
		}
	}
}

func mustParse(t *testing.T, y string) Config {
	t.Helper()
	c, err := ParseConfig("p.yaml", []byte(y))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Every extension a reference claim names is a known model format: a claim
// for any other name would never be asked about.
func TestReferenceClaimsAreOfKnownFormats(t *testing.T) {
	known := map[string]bool{}
	for _, f := range catalog.ModelFormats() {
		for _, e := range f.Extensions {
			known[e] = true
		}
	}
	if err := domain.ValidateClaims(PickleReads()); err != nil {
		t.Fatal(err)
	}
	for _, c := range PickleReads() {
		for _, e := range c.Extensions {
			if !known[e] {
				t.Errorf("%s is read by the pickle scanner and is no model format of the catalog", e)
			}
		}
	}
	// The formats no scanner reads are not claimed, which is what a scan of
	// them reports.
	for _, c := range PickleReads() {
		for _, e := range c.Extensions {
			if e == ".mlmodel" || e == ".tflite" {
				t.Errorf("%s is claimed", e)
			}
		}
	}
}

// Claims are copied: a caller that changes what it was given does not change
// the manifest.
func TestPickleReadsAreACopy(t *testing.T) {
	a := PickleReads()
	a[0].Extensions[0] = ".changed"
	if PickleReads()[0].Extensions[0] == ".changed" {
		t.Error("the manifest was changed")
	}
}

// memFile is a file in memory.
type memFile struct{ *bytes.Reader }

func (memFile) Close() error { return nil }

// The reference scanner opens a file by its name and its first bytes; the
// claims copy that by hand. plugins/pickle-scanner/test_scanner.py runs the
// scanner on the same samples (testdata/reads.json) and says which it opened,
// so a claim that drifts from the scanner fails one of the two tests.
func TestPickleReadsAgreeWithTheScanner(t *testing.T) {
	b, err := os.ReadFile("../../../plugins/pickle-scanner/testdata/reads.json")
	if err != nil {
		t.Fatal(err)
	}
	var samples []struct {
		Name, Hex, Note string
		Read            bool
	}
	if err := json.Unmarshal(b, &samples); err != nil {
		t.Fatal(err)
	}
	if len(samples) < 40 {
		t.Fatalf("%d samples", len(samples))
	}
	formats, claims := catalog.ModelFormats(), PickleReads()
	for _, s := range samples {
		data, err := hex.DecodeString(s.Hex)
		if err != nil {
			t.Fatal(err)
		}
		open := func() domain.File { return memFile{bytes.NewReader(data)} }
		format, _, _, unread := domain.UnreadFormat(s.Name, false, open, formats, claims)
		if format == "" {
			t.Errorf("%s is no model format of the catalog", s.Name)
		}
		if unread == s.Read {
			t.Errorf("%s (%s): the scanner read it: %v, and the claims say unread: %v", s.Name, s.Note, s.Read, unread)
		}
	}
}
