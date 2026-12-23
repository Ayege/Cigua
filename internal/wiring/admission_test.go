package wiring

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"

	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/adapters/outbound/store"
	"github.com/ayege/cigua/api/v1alpha1"
	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// byoPlugins is a plugins file with the three kinds of bring-your-own
// detector beside the admitted ones (ADR-0079): ml-detectors with a swapped
// model (+byo), an unlisted plugin, a plugin the index rejects (with the
// operator's acknowledgement) and the admitted Coraza plugin.
const byoPlugins = `plugins:
  - {name: ml-detectors, kind: Detector, endpoint: "127.0.0.1:1"}
  - {name: my-guard, kind: Detector, endpoint: "127.0.0.1:2"}
  - {name: llamafirewall, kind: Detector, endpoint: "127.0.0.1:3", bringYourOwn: "Llama licence accepted by legal; scored with cigua bench"}
  - {name: coraza-crs, kind: Detector, endpoint: "127.0.0.1:4"}
`

// byoFiles rates byoPlugins against the repository's plugin index and
// scorecards, with ml-detectors answering as version.
func byoFiles(t *testing.T, mlVersion string) CoverageFiles {
	t.Helper()
	plugins := filepath.Join(t.TempDir(), "plugins.yaml")
	if err := os.WriteFile(plugins, []byte(byoPlugins), 0o600); err != nil {
		t.Fatal(err)
	}
	answers := map[string]ports.DetectorRef{
		"ml-detectors":  {Version: mlVersion, Detections: []domain.DetectionID{"CG-PI-001", "CG-GND-001"}},
		"my-guard":      {Version: "1.0.0", Detections: []domain.DetectionID{"CG-URL-001"}},
		"llamafirewall": {Version: "1.0.1", Detections: []domain.DetectionID{"CG-AG-003"}},
		"coraza-crs":    {Version: "0.5.0", Detections: []domain.DetectionID{"CG-SQL-001", "CG-CODE-001"}},
	}
	return CoverageFiles{Plugins: plugins, Index: filepath.Join("..", "..", "plugins", "index.yaml"), Scorecards: filepath.Join("..", "..", "bench", "scorecards"),
		Probe: func(_ context.Context, sp pluginrt.PluginSpec) (ports.DetectorRef, error) {
			ref := answers[sp.Name]
			ref.Name, ref.NotAdmitted = sp.Name, sp.NotAdmitted
			return ref, nil
		}}
}

func byoReport(t *testing.T, f CoverageFiles, source domain.DetectorSource) (map[domain.DetectionID]app.CoverageRow, []domain.Finding) {
	t.Helper()
	p := domain.DefaultProfile()
	p.DetectorSource = source
	for _, id := range []domain.DetectionID{"CG-PI-001", "CG-GND-001", "CG-URL-001", "CG-AG-003", "CG-SQL-001"} {
		p.Detections[id] = domain.DetectionRule{Enabled: true, Threshold: 0.5}
	}
	in, pc, err := f.Inputs(context.Background(), &v1alpha1.Bundle{})
	if err != nil {
		t.Fatal(err)
	}
	in.Profile = p
	rows := map[domain.DetectionID]app.CoverageRow{}
	for _, r := range app.ComputeCoverage(in).Rows {
		rows[r.ID] = r
	}
	pc.Profiles = []domain.Profile{p}
	return rows, app.ReviewConfig(pc)
}

func byoFindings(fs []domain.Finding) map[string]domain.Finding {
	out := map[string]domain.Finding{}
	for _, f := range fs {
		if f.DetectionID == app.IDBringYourOwn {
			out[f.Resource.Name] = f
		}
	}
	return out
}

// With the default models ml-detectors is admitted and rated on Cigua's
// scorecards; with a swapped model it is bring your own and unmeasured.
// The unlisted and the rejected plugin are labelled with the index's reason;
// the acknowledged one is information. Nothing is refused.
func TestCoverageLabelsBringYourOwnDetectors(t *testing.T) {
	rows, fs := byoReport(t, byoFiles(t, "0.4.0"), domain.DetectorSourceAny)
	if r := rows["CG-GND-001"]; r.Detector != "ml-detectors" || r.BringYourOwn != "" || r.Suite == "" {
		t.Fatalf("default ml-detectors: %+v", r)
	}
	byo := byoFindings(fs)
	if len(byo) != 2 || byo["my-guard"].Severity != domain.SeverityLow || !strings.Contains(byo["my-guard"].Message, "not in the plugin index") {
		t.Fatalf("CG-POS-030: %+v", byo)
	}
	lf := byo["llamafirewall"]
	if lf.Severity != domain.SeverityInfo || !strings.Contains(lf.Message, "rejected by the plugin index: Below the 7.0 bar") ||
		!strings.Contains(lf.Message, "Llama licence accepted by legal") {
		t.Fatalf("rejected and acknowledged: %+v", lf)
	}
	if r := rows["CG-URL-001"]; r.Detector != "my-guard" || r.BringYourOwn != "not in the plugin index" {
		t.Errorf("the unlisted plugin is not rated, or not labelled: %+v", r)
	}

	rows, fs = byoReport(t, byoFiles(t, "0.4.0+byo.1a2b3c4d"), domain.DetectorSourceAny)
	r := rows["CG-GND-001"]
	if r.Detector != "ml-detectors" || r.BringYourOwn == "" || r.Suite != "" || r.Status == app.CovCovered || !strings.Contains(r.Reason, "no scorecard for this exact build") {
		t.Fatalf("+byo ml-detectors is credited with 0.4.0's scorecards: %+v", r)
	}
	if f := byoFindings(fs)["ml-detectors"]; f.Severity != domain.SeverityLow || !strings.Contains(f.Message, "0.4.0+byo.1a2b3c4d") {
		t.Fatalf("+byo ml-detectors finding: %+v", f)
	}
}

// admitted mode refuses the three kinds, whatever the acknowledgement, and
// leaves the admitted plugins rated.
func TestCoverageRefusesBringYourOwnWhenAdmittedOnly(t *testing.T) {
	rows, fs := byoReport(t, byoFiles(t, "0.4.0+byo.1a2b3c4d"), domain.DetectorSourceAdmitted)
	for _, id := range []domain.DetectionID{"CG-GND-001", "CG-URL-001", "CG-AG-003"} {
		if r := rows[id]; r.Status != app.CovNotCovered || !strings.HasPrefix(r.Reason, "refused: not admitted (") {
			t.Errorf("%s: %+v", id, r)
		}
	}
	if r := rows["CG-SQL-001"]; r.Detector != "coraza-crs" || r.Suite == "" {
		t.Errorf("the admitted plugin is not rated: %+v", r)
	}
	var risks []string
	for _, f := range fs {
		if f.DetectionID == app.IDWeakProtection && f.Attributes["setting"] == "spec.detectors.source" && f.Severity == domain.SeverityMedium {
			risks = append(risks, f.Message)
		}
	}
	if len(risks) != 3 { // CG-GND-001, CG-URL-001, CG-AG-003; garak, a reference scanner, lists CG-PI-001
		t.Fatalf("admitted-only risks: %v", risks)
	}
}

// No plugin index read: nothing counts as admitted.
func TestNoIndexAdmitsNothing(t *testing.T) {
	f := byoFiles(t, "0.4.0")
	f.Index = ""
	rows, _ := byoReport(t, f, domain.DetectorSourceAny)
	r := rows["CG-GND-001"]
	if r.BringYourOwn != pluginrt.NoIndex || !strings.Contains(r.Reason, "the operator's to stand behind") {
		t.Fatalf("without an index: %+v", r)
	}
	// admitted mode refuses every plugin.
	rows, _ = byoReport(t, f, domain.DetectorSourceAdmitted)
	if r := rows["CG-SQL-001"]; !strings.HasPrefix(r.Reason, "refused: not admitted (no plugin index was read") {
		t.Fatalf("without an index, admitted mode: %+v", r)
	}
}

// countingDetector is lateDetector that counts its Detect calls.
type countingDetector struct {
	lateDetector
	calls *atomic.Int32
}

func (c countingDetector) Detect(ctx context.Context, r *pluginv1.DetectRequest) (*pluginv1.DetectResponse, error) {
	c.calls.Add(1)
	return c.lateDetector.Detect(ctx, r)
}

// The guard reads the plugin index (ADR-0079): with an admitted-only
// profile a plugin the index does not list as reference (not listed,
// rejected, candidate, test-only, unpublished) gets no traffic and its id
// is unchecked (tool calls fail closed); a reference one runs. Without the
// switch all of them run.
func TestGuardRefusesUnadmittedPluginsWhenAdmittedOnly(t *testing.T) {
	ctx := context.Background()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	s := grpc.NewServer()
	pluginv1.RegisterDetectorServer(s, countingDetector{calls: &calls})
	go func() { _ = s.Serve(lis) }()
	t.Cleanup(s.Stop)
	plugins := filepath.Join(t.TempDir(), "plugins.yaml")
	if err := os.WriteFile(plugins, []byte("plugins:\n  - {name: late, kind: Detector, endpoint: \""+lis.Addr().String()+"\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		index   string
		refused bool
	}{
		"unlisted":    {index: "plugins: []\n", refused: true},
		"rejected":    {index: "plugins:\n  - {name: late, kind: Detector, status: rejected, note: stale}\n", refused: true},
		"candidate":   {index: "plugins:\n  - {name: late, kind: Detector, status: candidate}\n", refused: true},
		"test-only":   {index: "plugins:\n  - {name: late, kind: Detector, status: test-only}\n", refused: true},
		"unpublished": {index: "plugins:\n  - {name: late, kind: Detector, status: unpublished}\n", refused: true},
		"admitted":    {index: "plugins:\n  - {name: late, kind: Detector, status: reference}\n"},
	} {
		t.Run(name, func(t *testing.T) {
			index := filepath.Join(t.TempDir(), "index.yaml")
			if err := os.WriteFile(index, []byte(tc.index), 0o600); err != nil {
				t.Fatal(err)
			}
			g, err := BuildGuard(ctx, GuardOptions{PluginsFile: plugins, PluginIndex: index, NoBuiltinDetectors: true})
			if err != nil {
				t.Fatal(err)
			}
			defer g.Close()
			if err := g.WaitReady(ctx, 20*time.Second); err != nil {
				t.Fatal(err)
			}
			for _, mode := range []domain.DetectorSource{domain.DetectorSourceAny, domain.DetectorSourceAdmitted} {
				p := domain.DefaultProfile()
				p.DetectorSource = mode
				p.Detections["CG-CODE-001"] = domain.DetectionRule{Enabled: true, Action: domain.ActionBlock, Threshold: 0.5}
				before := calls.Load()
				v, err := g.Inspect.Inspect(ctx, p, domain.Content{RequestID: "r", Direction: domain.DirectionToolCall, Body: []byte("ls")})
				if err != nil {
					t.Fatal(err)
				}
				ran := calls.Load() > before
				refused := tc.refused && mode == domain.DetectorSourceAdmitted
				if ran == refused || refused != slices.Contains(v.FailedDetectors, "late") || refused && v.Action != domain.ActionBlock {
					t.Errorf("%s: ran %v, failed %v, action %s, reasons %v", mode, ran, v.FailedDetectors, v.Action, v.Reasons)
				}
			}
		})
	}
}

// `cigua plugin verify` states admission: admitted, bring your own with the
// index's reason, or, under an admitted-only profile, refused. The switch
// covers detectors only, so an extractor Cigua does not admit is labelled
// and never refused.
func TestAdmissionLine(t *testing.T) {
	index := filepath.Join("..", "..", "plugins", "index.yaml")
	strict := domain.DefaultProfile()
	strict.DetectorSource = domain.DetectorSourceAdmitted
	const det, ext = "Detector", "Extractor"
	for _, tc := range []struct {
		kind, name, version string
		p                   domain.Profile
		want                string
		refused             bool
	}{
		{det, "ml-detectors", "0.4.0", domain.DefaultProfile(), "admitted: ", false},
		{det, "ml-detectors", "0.4.0", strict, "admitted: ", false},
		{det, "ml-detectors", "0.4.0+byo.1a2b3c4d", domain.DefaultProfile(), "bring your own: bring-your-own build 0.4.0+byo.1a2b3c4d", false},
		{det, "ml-detectors", "0.4.0+byo.1a2b3c4d", strict, "refused: not admitted (bring-your-own build", true},
		{det, "my-guard", "1.0", domain.DefaultProfile(), "bring your own: not in the plugin index", false},
		{det, "my-guard", "1.0", strict, "refused: not admitted (not in the plugin index", true},
		{det, "llm-guard", "0.3.16", domain.DefaultProfile(), "bring your own: rejected by the plugin index: Last release 0.3.16", false},
		{det, "llama-guard", "4", strict, "refused: not admitted (rejected by the plugin index: Model weights under the Llama Community License", true},
		{det, "coraza-crs", "0.5.0", strict, "admitted: ", false},
		{det, "presidio", "2.2", domain.DefaultProfile(), "bring your own: listed in the plugin index as candidate, not reference", false},
		{det, "presidio", "2.2", strict, "refused: not admitted (listed in the plugin index as candidate, not reference", true},
		{det, "toy-detector", "0.1.0", strict, "refused: not admitted (listed in the plugin index as test-only, not reference", true},
		{det, "cloud-guardrails", "0.1.0", strict, "refused: not admitted (listed in the plugin index as unpublished, not reference", true},
		{ext, "doc-extractor", "0.1.0", strict, "bring your own: listed in the plugin index as unpublished, not reference", false},
		{ext, "my-ocr", "1.0", strict, "bring your own: not in the plugin index", false},
	} {
		line, refused, err := Admission(index, tc.p, tc.kind, tc.name, tc.version)
		if err != nil || !strings.HasPrefix(line, tc.want) || refused != tc.refused {
			t.Errorf("%s %s %s (%s): %q refused=%v err=%v", tc.kind, tc.name, tc.version, tc.p.DetectorSource, line, refused, err)
		}
	}
}

// firingDetector is "late" reporting CG-CODE-001 on every request.
type firingDetector struct{ lateDetector }

func (firingDetector) Detect(context.Context, *pluginv1.DetectRequest) (*pluginv1.DetectResponse, error) {
	return &pluginv1.DetectResponse{Detections: []*pluginv1.Detection{{DetectionId: "CG-CODE-001", Score: 0.99}}}, nil
}

// The guard rates a verdict's detection with the plugin's admission
// (ADR-0079): a detector the index does not admit is rated only on a
// scorecard of its exact build, so the scorecard of another version leaves
// it unmeasured; an admitted one is rated on that scorecard.
func TestGuardVerdictQualityKnowsAdmission(t *testing.T) {
	ctx := context.Background()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer()
	pluginv1.RegisterDetectorServer(s, firingDetector{})
	go func() { _ = s.Serve(lis) }()
	t.Cleanup(s.Stop)
	plugins := filepath.Join(t.TempDir(), "plugins.yaml")
	if err := os.WriteFile(plugins, []byte("plugins:\n  - {name: late, kind: Detector, endpoint: \""+lis.Addr().String()+"\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cards := t.TempDir()
	if err := (store.Scorecards{Dir: cards}).Put(ctx, domain.Scorecard{Detector: "late", Version: "0.9.0", Suite: "ext", P95: time.Millisecond,
		Detections: []domain.DetectionScore{{ID: "CG-CODE-001", F1: 1, Recall: 1}}}); err != nil {
		t.Fatal(err)
	}
	for status, unmeasured := range map[string]bool{"reference": false, "candidate": true, "rejected": true} {
		t.Run(status, func(t *testing.T) {
			index := filepath.Join(t.TempDir(), "index.yaml")
			if err := os.WriteFile(index, []byte("plugins:\n  - {name: late, kind: Detector, status: "+status+"}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			g, err := BuildGuard(ctx, GuardOptions{PluginsFile: plugins, PluginIndex: index, ScorecardDir: cards, NoBuiltinDetectors: true})
			if err != nil {
				t.Fatal(err)
			}
			defer g.Close()
			if err := g.WaitReady(ctx, 20*time.Second); err != nil {
				t.Fatal(err)
			}
			p := domain.DefaultProfile()
			p.Detections["CG-CODE-001"] = domain.DetectionRule{Enabled: true, Action: domain.ActionBlock, Threshold: 0.5}
			v, err := g.Inspect.Inspect(ctx, p, domain.Content{RequestID: "r", Direction: domain.DirectionToolCall, Body: []byte("ls")})
			if err != nil {
				t.Fatal(err)
			}
			q, ok := v.Coverage["CG-CODE-001"]
			if !ok || q.Detector != "late" || q.Version != "1.0.0" || (q.Status == "unmeasured") != unmeasured {
				t.Fatalf("verdict quality %+v (present %v), want unmeasured %v", q, ok, unmeasured)
			}
		})
	}
}
