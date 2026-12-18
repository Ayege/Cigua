package wiring

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/app"
)

// coverageFixture writes a plugins file and its index into a temporary
// directory.
func coverageFixture(t *testing.T, plugins, index string) CoverageFiles {
	t.Helper()
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	return CoverageFiles{Plugins: write("plugins.yaml", plugins), Index: write("index.yaml", index)}
}

const fixtureIndex = `plugins:
  - name: live-det
    kind: Detector
    version: "1.0.0"
    detections: [CG-PI-001]
    status: reference
  - name: shadow-det
    kind: Detector
    version: "2.0.0"
    detections: [CG-PI-001, CG-DLP-001]
    status: reference
`

func sourceNames(in app.CoverageInput) map[string]bool {
	m := map[string]bool{}
	for _, s := range in.Sources {
		m[s.Name] = true
	}
	return m
}

// B448: a shadow detector (ADR-0035) never decides, so it is no coverage;
// the guard leaves it out (DetectorSources), and so do the operator's review
// and `cigua coverage`.
func TestCoverageInputsLeaveShadowDetectorsOut(t *testing.T) {
	f := coverageFixture(t, `plugins:
  - {name: live-det, kind: Detector, endpoint: "127.0.0.1:1"}
  - {name: shadow-det, kind: Detector, endpoint: "127.0.0.1:2", shadow: true, replaces: live-det}
`, fixtureIndex)
	in, _, err := f.Inputs(context.Background(), &v1alpha1.Bundle{})
	if err != nil {
		t.Fatal(err)
	}
	got := sourceNames(in)
	if !got["live-det"] {
		t.Errorf("the live detector is not a coverage source: %v", got)
	}
	if got["shadow-det"] {
		t.Errorf("a shadow detector counts as coverage: %v", got)
	}
}
