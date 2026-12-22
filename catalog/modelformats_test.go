package catalog

import (
	"strings"
	"testing"
)

func TestModelFormats(t *testing.T) {
	fs := ModelFormats()
	want := map[string]bool{".mlmodel": false, ".tflite": false, ".bin": false, ".pkl": false}
	dirs := map[string]bool{}
	for _, f := range fs {
		for _, e := range f.Extensions {
			if _, ok := want[e]; ok {
				want[e] = true
			}
		}
		for _, d := range f.Dirs {
			dirs[d] = true
		}
	}
	for e, ok := range want {
		if !ok {
			t.Errorf("%s is not a model format", e)
		}
	}
	if !dirs[".mlpackage"] {
		t.Error("a Core ML package is a folder")
	}
	// A source file or a document is never an AI file.
	for _, f := range fs {
		for _, e := range f.Extensions {
			switch e {
			case ".go", ".py", ".md", ".txt", ".json", ".yaml", ".yml", ".dat", ".data", ".model":
				t.Errorf("%s names no model: %s", e, f.Name)
			}
		}
	}
}

func TestParseModelFormatsRefusesWhatCouldNotName(t *testing.T) {
	for name, in := range map[string]string{
		"no name":      "formats: [{extensions: [.x]}]",
		"no extension": "formats: [{name: X}]",
		"a pattern":    "formats: [{name: X, extensions: ['*']}]",
		"upper case":   "formats: [{name: X, extensions: [.TFLITE]}]",
		"a repeat":     "formats: [{name: X, extensions: [.x]}, {name: Y, extensions: [.x]}]",
		"unknown key":  "formats: [{name: X, extensions: [.x], extension: [.y]}]",
	} {
		if _, err := ParseModelFormats([]byte(in)); err == nil || !strings.Contains(err.Error(), "model formats") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
