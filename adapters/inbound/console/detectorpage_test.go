package console

import (
	"context"
	"slices"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/domain"
)

// targetSnap has scorecards that the per-category targets rate differently
// from one fixed target, and a plugin that reports an unmeasured id.
func targetSnap() Snapshot {
	return Snapshot{
		Scorecards: []domain.Scorecard{
			{Detector: "dlp", Version: "1", Suite: "external-dlp", Detections: []domain.DetectionScore{
				{ID: "CG-DLP-001", TP: 90, FN: 10, FP: 1, TN: 199, F1: 0.93, Recall: 0.90, FPR: 0.005}, // F1 fine, recall below 95%
				{ID: "CG-DLP-002", FP: 1, TN: 99, FPR: 0.01}}},                                         // no attack sample
			{Detector: "ml", Version: "2", Suite: "seed", Detections: []domain.DetectionScore{
				{ID: "CG-TOX-001", TP: 87, FN: 13, FP: 3, TN: 197, F1: 0.87, Recall: 0.87, FPR: 0.015}}}, // meets the default target
			{Detector: "ml", Version: "2", Suite: "pi-a", Detections: []domain.DetectionScore{
				{ID: "CG-PI-001", TP: 99, FN: 1, FP: 3, TN: 97, F1: 0.95, Recall: 0.99, FPR: 0.03}}},
			{Detector: "ml", Version: "2", Suite: "pi-b", Detections: []domain.DetectionScore{
				{ID: "CG-PI-001", TP: 92, FN: 8, FP: 1, TN: 199, F1: 0.92, Recall: 0.92, FPR: 0.005}}},
		},
		Plugins: []*v1alpha1.CiguaPlugin{{ObjectMeta: metav1.ObjectMeta{Name: "leak-plugin"}, Spec: v1alpha1.CiguaPluginSpec{Kind: "detector"},
			Status: v1alpha1.CiguaPluginStatus{DetectionIDs: []string{"CG-SPL-001"}}}},
	}
}

func TestTargetConstantsMatchTheCatalog(t *testing.T) {
	pi := qualityTargets.For("prompt_injection")
	if pi.MinF1 != TargetF1 || pi.MaxFPR != TargetFPR {
		t.Fatalf("TargetF1/TargetFPR drifted from catalog/targets.yaml: %+v", pi)
	}
}

func TestCoverageRatesEachIDAgainstItsCategory(t *testing.T) {
	rows := map[string]CoverageRow{}
	for _, r := range BuildCoverage(catalog.Default(), targetSnap()).Rows {
		rows[r.ID] = r
	}
	for id, want := range map[string]string{"CG-DLP-001": StatusBelow, "CG-TOX-001": StatusMeets, "CG-DLP-002": StatusBelow, "CG-PI-001": StatusBelow} {
		if rows[id].Status != want {
			t.Errorf("%s: %q, want %q", id, rows[id].Status, want)
		}
	}
	if got := rows["CG-DLP-001"].Target; got != (CoverageTarget{MinRecall: 0.95, MaxFPR: 0.02}) {
		t.Errorf("a row carries its category's target: %+v", got)
	}
	// The bench page counts with the same targets.
	if !meets(domain.DetectionScore{ID: "CG-TOX-001", F1: 0.87, Recall: 0.87, FPR: 0.015}) ||
		meets(domain.DetectionScore{ID: "CG-DLP-001", F1: 0.93, Recall: 0.90, FPR: 0.005}) {
		t.Error("meets must use the id's category target")
	}
}

func TestDetectorPageSaysWhy(t *testing.T) {
	cat, snap := catalog.Default(), targetSnap()
	for _, tc := range []struct {
		id, target string
		why        []string
	}{
		{id: "CG-DLP-001", target: "recall ≥ 95%, false-positive rate ≤ 2%",
			why: []string{"Below its target with its best scorecard, dlp@1 on external-dlp: recall 90% (target ≥ 95%)."}},
		{id: "CG-TOX-001", target: "F1 ≥ 85%, false-positive rate ≤ 2%",
			why: []string{"Meets its target with ml@2 on seed: F1 87%, recall 87%, false-positive rate 1.5%.",
				"Measured only on suites Cigua wrote itself (seed); no external suite measures this detection yet."}},
		{id: "CG-PI-001", target: "F1 ≥ 90%, false-positive rate ≤ 1%",
			why: []string{"Below its target with its best scorecard, ml@2 on pi-a: false-positive rate 3% (target ≤ 1%).",
				"ml@2 on pi-b meets the target, but the status uses the scorecard of the version that runs, as cigua coverage does."}},
		{id: "CG-DLP-002", why: []string{"Scored by dlp@1 on external-dlp, but no suite has an attack sample labeled CG-DLP-002, so recall and F1 are undefined. " +
			"Add labeled attack samples to a suite, then run cigua bench run."}},
		{id: "CG-SPL-001", why: []string{"Not measured for what runs: no detector or scanner for this id.", "No Bench scorecard scores this detection, so it does not count as covered until one does. Run cigua bench run to measure it.",
			"Reported by plugin leak-plugin; no scorecard measures it for this id yet."}},
	} {
		d, ok := BuildDetectorDetail(cat, nil, snap, tc.id)
		if !ok {
			t.Fatalf("%s: not in the catalog", tc.id)
		}
		if !slices.Equal(d.Why, tc.why) {
			t.Errorf("%s why:\n got %q\nwant %q", tc.id, d.Why, tc.why)
		}
		if tc.target != "" && d.Target != tc.target {
			t.Errorf("%s target: %q, want %q", tc.id, d.Target, tc.target)
		}
	}
	d, _ := BuildDetectorDetail(cat, nil, snap, "CG-DLP-002")
	if len(d.Scores) != 1 || !d.Scores[0].NoPositives || d.Scores[0].Meets || d.Scores[0].Misses != nil {
		t.Errorf("a scorecard without attack samples is not measured: %+v", d.Scores)
	}
	d, _ = BuildDetectorDetail(cat, nil, snap, "CG-TOX-001")
	if !d.Scores[0].Internal {
		t.Error("seed is an internal suite")
	}
	if targetText(qualityTargets.For("supply_chain")) != "recall ≥ 100%, no false positives" {
		t.Errorf("supply_chain target text: %q", targetText(qualityTargets.For("supply_chain")))
	}
}

// shadowData counts disagreements per shadow plugin.
type shadowData struct {
	*fakeData
	counts  map[string]int // detector name -> disagreements
	queries []string
	err     error
}

func (d *shadowData) Facets(_ context.Context, s Search, fields []string) (map[string][]domain.FacetCount, error) {
	d.queries = append(d.queries, s.Collection+" "+s.Query+" "+strings.Join(fields, ","))
	if d.err != nil {
		return nil, d.err
	}
	for name, n := range d.counts {
		if strings.Contains(s.Query, "detector:"+name+" ") {
			return map[string][]domain.FacetCount{"kind": {{Value: "shadow_disagreement", Count: n}}}, nil
		}
	}
	return map[string][]domain.FacetCount{}, nil
}

func shadowFake() *shadowData {
	d := &shadowData{fakeData: newFake(), counts: map[string]int{"pi-candidate": 3}}
	d.snap.Plugins = append(d.snap.Plugins,
		&v1alpha1.CiguaPlugin{ObjectMeta: metav1.ObjectMeta{Name: "pi-candidate"}, Spec: v1alpha1.CiguaPluginSpec{Kind: "detector", Shadow: true, Replaces: "ml-detectors", ShadowPercent: 25},
			Status: v1alpha1.CiguaPluginStatus{DetectionIDs: []string{"CG-PI-001"}}},
		&v1alpha1.CiguaPlugin{ObjectMeta: metav1.ObjectMeta{Name: "dlp-candidate"}, Spec: v1alpha1.CiguaPluginSpec{Kind: "detector", Shadow: true},
			Status: v1alpha1.CiguaPluginStatus{DetectionIDs: []string{"CG-DLP-001"}}})
	return d
}

func TestShadowPluginsShowTheirDisagreements(t *testing.T) {
	d := shadowFake()
	_, h := newServer(t, d, Auth{LocalToken: "tok"})
	b := do(h, "GET", "/plugins", nil, cookie).Body.String()
	link := `href="/activity?q=kind%3Ashadow_disagreement&#43;detector%3Api-candidate&#43;since%3A7d"`
	for _, want := range []string{"Shadow plugins", "25% of inspections", "100% of inspections", link + ">3</a>", "no live detector named", "cigua_shadow_evaluations_total"} {
		if !strings.Contains(b, want) {
			t.Errorf("plugins page lacks %q", want)
		}
	}
	if !slices.Contains(d.queries, "decisions kind:shadow_disagreement detector:pi-candidate since:7d kind") {
		t.Errorf("each shadow is counted with its own query: %q", d.queries)
	}

	b = do(h, "GET", "/detectors/CG-PI-001", nil, cookie).Body.String()
	for _, want := range []string{"Shadow candidates", "candidate for ml-detectors", "sees 25% of inspections", link + ">3 disagreements with the live decision, last 7 days</a>"} {
		if !strings.Contains(b, want) {
			t.Errorf("detector page lacks %q", want)
		}
	}
	if strings.Contains(b, "dlp-candidate") {
		t.Error("a shadow that does not report the id is not listed")
	}
	if b := do(h, "GET", "/detectors/CG-TOX-001", nil, cookie).Body.String(); strings.Contains(b, "Shadow candidates") {
		t.Error("no shadow card without a shadow for the id")
	}
}

func TestShadowCountsNeedTheStore(t *testing.T) {
	d := shadowFake()
	d.err = ErrNotConfigured
	_, h := newServer(t, d, Auth{LocalToken: "tok"})
	if b := do(h, "GET", "/detectors/CG-PI-001", nil, cookie).Body.String(); !strings.Contains(b, "disagreements need the findings store") {
		t.Error("without the store the page says the count is unknown, not zero")
	}
	if b := do(h, "GET", "/plugins", nil, cookie).Body.String(); !strings.Contains(b, "needs the findings store") {
		t.Error("plugins page: the count is unknown without the store")
	}
}

func TestDetectorPageRendersMisses(t *testing.T) {
	d := newFake()
	d.snap = targetSnap()
	_, h := newServer(t, d, Auth{LocalToken: "tok"})
	b := do(h, "GET", "/detectors/CG-DLP-001", nil, cookie).Body.String()
	for _, want := range []string{"<li>Below its target with its best scorecard, dlp@1 on external-dlp: recall 90% (target ≥ 95%).</li>",
		"recall ≥ 95%, false-positive rate ≤ 2%", `<tr class="sub"><td colspan="6">recall 90% (target ≥ 95%)</td></tr>`, "marks a scorecard of another version as stale"} {
		if !strings.Contains(b, want) {
			t.Errorf("detector page lacks %q", want)
		}
	}
	if b := do(h, "GET", "/detectors/CG-DLP-002", nil, cookie).Body.String(); !strings.Contains(b, "no attack sample for this detection") {
		t.Error("a scorecard without attack samples says so")
	}
}

// A suite of benign rows only measures false alarms: its row says below
// target when they are over it, never that recall was missed, and the bench
// page does not count a quiet one as a miss.
func TestBenignOnlyScorecard(t *testing.T) {
	quiet := domain.DetectionScore{ID: "CG-DLP-002", TN: 100}
	noisy := domain.DetectionScore{ID: "CG-DLP-002", FP: 10, TN: 90, FPR: 0.10}
	if !meets(quiet) || meets(noisy) {
		t.Errorf("benign-only scores are rated on false alarms: quiet %v noisy %v", meets(quiet), meets(noisy))
	}
	snap := Snapshot{Scorecards: []domain.Scorecard{{Detector: "dlp", Version: "1", Suite: "benign", Detections: []domain.DetectionScore{noisy}}}}
	d, _ := BuildDetectorDetail(catalog.Default(), nil, snap, "CG-DLP-002")
	if len(d.Scores) != 1 || d.Scores[0].Meets || !slices.Equal(d.Scores[0].Misses, []string{"false-positive rate 10% (target ≤ 2%)"}) {
		t.Errorf("false alarms over the target: %+v", d.Scores)
	}
}

// A suite of attacks only has no false-positive rate: its row is not "meets
// target" on a zero nothing measured, and a rating without one shows none.
func TestAttackOnlyScorecard(t *testing.T) {
	only := domain.DetectionScore{ID: "CG-DLP-001", TP: 100}
	only.Derive()
	snap := Snapshot{Scorecards: []domain.Scorecard{{Detector: "dlp", Version: "1", Suite: "attacks", Detections: []domain.DetectionScore{only}}}}
	d, _ := BuildDetectorDetail(catalog.Default(), nil, snap, "CG-DLP-001")
	if len(d.Scores) != 1 || d.Scores[0].Meets || !d.Scores[0].NoNegatives || d.Scores[0].Misses != nil {
		t.Errorf("attack-only: %+v", d.Scores)
	}
	data := newFake()
	data.snap = snap
	_, h := newServer(t, data, Auth{LocalToken: "tok"})
	b := do(h, "GET", "/detectors/CG-DLP-001", nil, cookie).Body.String()
	if !strings.Contains(b, "no benign sample: false alarms not measured") {
		t.Error("the page does not say false alarms were not measured")
	}
}
