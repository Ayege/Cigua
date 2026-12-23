package wiring

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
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

// A shadow detector (ADR-0035) never decides, so it is no coverage;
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

// The review rates a plugin that answers from one that is only
// configured. A Detector plugin the probe reaches is rated on what it says
// (version, directions); one it does not reach, or that is not asked, is
// configured only, and so is a scanner of the plugins file, which cannot be
// asked. The reference scanners that run in the CLI stay verified, and a
// shadow detector is never asked.
func TestCoverageInputsSeparateAnsweringFromConfigured(t *testing.T) {
	f := coverageFixture(t, `plugins:
  - {name: live-det, kind: Detector, endpoint: "127.0.0.1:1"}
  - {name: down-det, kind: Detector, endpoint: "127.0.0.1:3"}
  - {name: shadow-det, kind: Detector, endpoint: "127.0.0.1:2", shadow: true}
  - {name: file-scan, kind: Scanner, command: ["/bin/true"]}
`, fixtureIndex+`  - name: down-det
    kind: Detector
    version: "3.0.0"
    detections: [CG-PI-001]
    status: reference
  - name: file-scan
    kind: Scanner
    detections: [CG-SC-004]
    status: reference-candidate
  - name: ref-scan
    kind: Scanner
    detections: [CG-SC-005]
    status: reference
`)
	byName := func(in app.CoverageInput) map[string]app.CoverageSource {
		m := map[string]app.CoverageSource{}
		for _, s := range in.Sources {
			m[s.Name] = s
		}
		return m
	}
	// Not asked: nothing configured counts as answering.
	in, _, err := f.Inputs(context.Background(), &v1alpha1.Bundle{})
	if err != nil {
		t.Fatal(err)
	}
	got := byName(in)
	for _, name := range []string{"live-det", "down-det", "file-scan"} {
		if !got[name].Unverified {
			t.Errorf("%s is rated as answering without being asked: %+v", name, got[name])
		}
	}
	if got["ref-scan"].Unverified {
		t.Errorf("the reference scanner that runs in the CLI is unverified: %+v", got["ref-scan"])
	}
	// Asked: the answering plugin is verified and rated on its Describe.
	var asked []string
	var mu sync.Mutex
	f.Probe = func(_ context.Context, sp pluginrt.PluginSpec) (ports.DetectorRef, error) {
		mu.Lock()
		asked = append(asked, sp.Name)
		mu.Unlock()
		if sp.Name == "down-det" {
			return ports.DetectorRef{}, errors.New("connection refused")
		}
		return ports.DetectorRef{Name: sp.Name, Version: "1.5.0", Detections: []domain.DetectionID{"CG-DLP-001"},
			Directions: []domain.Direction{domain.DirectionPrompt}}, nil
	}
	if in, _, err = f.Inputs(context.Background(), &v1alpha1.Bundle{}); err != nil {
		t.Fatal(err)
	}
	got = byName(in)
	// The index says CG-PI-001; the plugin that answers says CG-DLP-001, and
	// the guard counts what it says.
	if l := got["live-det"]; l.Unverified || l.Version != "1.5.0" || !slices.Equal(l.Directions, []domain.Direction{domain.DirectionPrompt}) ||
		!slices.Equal(l.IDs, []domain.DetectionID{"CG-DLP-001"}) {
		t.Errorf("an answering plugin is rated on its Describe: %+v", l)
	}
	if !got["down-det"].Unverified {
		t.Errorf("a plugin that does not answer is verified: %+v", got["down-det"])
	}
	slices.Sort(asked)
	if !slices.Equal(asked, []string{"down-det", "live-det"}) {
		t.Errorf("asked %v: only live detector plugins are asked", asked)
	}
}

// End to end: with a scorecard that meets target, the review rates the
// id covered when the plugin answers, and configured only, with a CG-POS-021
// finding, when it does not.
func TestReviewRatesAnAnsweringPluginCoveredAndADownOneConfigured(t *testing.T) {
	bench := t.TempDir()
	name := "coraza-crs@0.3.0.seed.yaml"
	b, err := os.ReadFile(filepath.Join("..", "..", "bench", "scorecards", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bench, name), b, 0o600); err != nil {
		t.Fatal(err)
	}
	f := coverageFixture(t, "plugins:\n  - {name: coraza-crs, kind: Detector, endpoint: \"127.0.0.1:1\"}\n", `plugins:
  - name: coraza-crs
    kind: Detector
    detections: [CG-SQL-001]
    bench: bench/scorecards/coraza-crs@0.3.0.seed.yaml
    status: reference
`)
	f.Scorecards = bench
	rate := func() app.CoverageRow {
		in, _, err := f.Inputs(context.Background(), &v1alpha1.Bundle{})
		if err != nil {
			t.Fatal(err)
		}
		in.Profile = domain.DefaultProfile()
		for _, r := range app.ComputeCoverage(in).Rows {
			if r.ID == "CG-SQL-001" {
				return r
			}
		}
		t.Fatal("no row for CG-SQL-001")
		return app.CoverageRow{}
	}
	f.Probe = func(_ context.Context, sp pluginrt.PluginSpec) (ports.DetectorRef, error) {
		return ports.DetectorRef{Name: sp.Name, Detections: []domain.DetectionID{"CG-SQL-001"}}, nil
	}
	if r := rate(); r.Status != app.CovCovered {
		t.Errorf("a plugin that answers: %+v", r)
	}
	// A plugin that answers without the id (an upgrade dropped it) does not
	// cover it, whatever the index says: the guard counts its Describe.
	f.Probe = func(_ context.Context, sp pluginrt.PluginSpec) (ports.DetectorRef, error) {
		return ports.DetectorRef{Name: sp.Name, Detections: []domain.DetectionID{"CG-CODE-001"}}, nil
	}
	if r := rate(); r.Status != app.CovNotCovered {
		t.Errorf("a plugin that answers without the id: %+v", r)
	}
	f.Probe = func(context.Context, pluginrt.PluginSpec) (ports.DetectorRef, error) {
		return ports.DetectorRef{}, errors.New("down")
	}
	if r := rate(); r.Status != app.CovConfigured {
		t.Errorf("a plugin that is down: %+v", r)
	}
	f.Probe = nil
	if r := rate(); r.Status != app.CovConfigured {
		t.Errorf("a plugin nothing asked: %+v", r)
	}
}

// A reference scanner that runs in the CLI and is also in the plugins file
// is rated once, as the verified reference scanner; Beyond leaves out that
// copy for coverage and for the compliance evidence alike, and keeps it when
// nothing else rates it.
func TestReferenceScannerInThePluginsFileIsRatedOnce(t *testing.T) {
	f := coverageFixture(t, `plugins:
  - {name: ref-scan, kind: Scanner, command: ["/bin/true"]}
  - {name: other-scan, kind: Scanner, command: ["/bin/true"]}
`, fixtureIndex+`  - name: ref-scan
    kind: Scanner
    detections: [CG-SC-005]
    status: reference
  - name: other-scan
    kind: Scanner
    detections: [CG-SC-004]
    status: candidate
`)
	in, _, err := f.Inputs(context.Background(), &v1alpha1.Bundle{})
	if err != nil {
		t.Fatal(err)
	}
	var refs []app.CoverageSource
	for _, s := range in.Sources {
		if s.Name == "ref-scan" {
			refs = append(refs, s)
		}
	}
	if len(refs) != 1 || refs[0].Unverified {
		t.Errorf("ref-scan rated %d time(s): %+v", len(refs), refs)
	}
	d, err := f.Detectors(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	names := func(srcs []app.CoverageSource) (out []string) {
		for _, s := range srcs {
			out = append(out, s.Name)
		}
		return out
	}
	if got := names(d.Beyond(d.Scanners)); !slices.Equal(got, []string{"other-scan"}) {
		t.Errorf("beyond the reference scanners: %v", got)
	}
	if got := names(d.Beyond(nil)); !slices.Equal(got, []string{"ref-scan", "other-scan"}) {
		t.Errorf("with no reference scanner counted: %v", got)
	}
}

// Each source carries the kind that runs it, so that spec.detectors.source,
// which covers detectors only (app.Switched), never refuses a scanner: a
// scanner of the plugins file, listed in the index or not, and a reference
// scanner are scanners; a detector plugin is a detector.
func TestCoverageSourcesCarryTheirKind(t *testing.T) {
	f := coverageFixture(t, `plugins:
  - {name: live-det, kind: Detector, endpoint: "127.0.0.1:1"}
  - {name: listed-scan, kind: Scanner, command: ["/bin/true"]}
  - {name: own-scan, kind: Scanner, command: ["/bin/true"]}
`, fixtureIndex+`  - name: listed-scan
    kind: Scanner
    detections: [CG-SC-002]
    status: candidate
  - name: ref-scan
    kind: Scanner
    detections: [CG-SC-005]
    status: reference
`)
	d, err := f.Detectors(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]string{}
	for _, s := range append(d.Scanners, d.Configured...) {
		kinds[s.Name] = s.Kind
	}
	want := map[string]string{"live-det": "Detector", "listed-scan": "Scanner", "own-scan": "Scanner", "ref-scan": "Scanner"}
	if !maps.Equal(kinds, want) {
		t.Errorf("kinds %v, want %v", kinds, want)
	}
	strict := domain.DefaultProfile()
	strict.DetectorSource = domain.DetectorSourceAdmitted
	for _, s := range d.Configured {
		if refused := app.Refusal(strict, s) != ""; refused != (s.Name == "live-det") {
			t.Errorf("%s (%s) refused=%v under admitted", s.Name, s.Kind, refused)
		}
	}
}
