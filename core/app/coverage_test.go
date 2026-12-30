package app

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// TestUnsignedPolicyFinding (ADR-0045, ADR-0018): a policy directory loaded
// with --allow-unsigned-policy is a high posture gap that names the
// directory, why it is unsigned and how to close the gap.
func TestUnsignedPolicyFinding(t *testing.T) {
	f := UnsignedPolicyFinding("/etc/cigua/policy", "no bundle.dsse")
	want := domain.Finding{DetectionID: "CG-POS-027", Title: "Policy directory runs without a verified signature",
		Category: domain.CategoryPosture, Severity: domain.SeverityHigh, Source: "policy-loader",
		Resource: domain.Resource{Kind: "policy-directory", Name: "/etc/cigua/policy"},
		Message:  "policy directory /etc/cigua/policy runs without a verified signature (no bundle.dsse; --allow-unsigned-policy)",
		Remediation: "sign the directory with `cigua policy sign`, configure the trusted key (--policy-key, chart guard.policyBundle) " +
			"and remove --allow-unsigned-policy"}
	if !reflect.DeepEqual(f, want) {
		t.Fatalf("finding\n got %+v\nwant %+v", f, want)
	}
}

func TestComputeCoverage(t *testing.T) {
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{
		{ID: "CG-PI-001", Title: "pi", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004},
		{ID: "CG-PI-003", Title: "ipi", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityCritical, OCSFClass: 2004},
		{ID: "CG-AG-002", Title: "tool", Category: domain.CategoryAgent, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004},
		{ID: "CG-DLP-001", Title: "pii", Category: domain.CategorySensitiveData, DefaultSeverity: domain.SeverityMedium, OCSFClass: 2004},
		{ID: "CG-PI-004", Title: "media", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004},
		{ID: "CG-POS-001", Title: "posture", Category: domain.CategoryPosture, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2003},
	})
	targets := domain.QualityTargets{ByCategory: map[domain.Category]domain.QualityTarget{
		"prompt_injection": {MinF1: 0.9, MaxFPR: 0.01}, "sensitive_data": {MinRecall: 0.95, MaxFPR: 0.02}, "default": {MinF1: 0.85, MaxFPR: 0.02}},
		Internal: map[string]bool{"seed": true}}
	card := func(det, ver, suite string, id domain.DetectionID, f1, recall, fpr float64) domain.Scorecard {
		return domain.Scorecard{Detector: det, Version: ver, Suite: suite, Detections: []domain.DetectionScore{{ID: id, F1: f1, Recall: recall, FPR: fpr}}}
	}
	rep := ComputeCoverage(CoverageInput{
		Catalog: cat, Profile: domain.DefaultProfile(), Targets: targets,
		Sources: []CoverageSource{{Name: "ml", Version: "0.2.0", IDs: []domain.DetectionID{"CG-PI-001", "CG-PI-003", "CG-DLP-001"}}},
		Scorecards: []domain.Scorecard{
			card("ml", "0.2.0", "seed", "CG-PI-001", 0.97, 0.95, 0),     // internal: good
			card("ml", "0.2.0", "external", "CG-PI-001", 0.54, 0.37, 0), // external: bad, and external wins
			card("ml", "0.1.0", "seed", "CG-PI-003", 0.99, 1, 0),        // stale version
			card("ml", "0.2.0", "seed", "CG-DLP-001", 0.98, 0.97, 0.01), // internal only, meets target
		},
		Deterministic: map[domain.DetectionID]string{"CG-AG-002": "policy"},
		Unresolved:    map[domain.DetectionID]string{"CG-PI-004": "no extractor"},
	})
	got := map[domain.DetectionID]CoverageRow{}
	for _, r := range rep.Rows {
		got[r.ID] = r
	}
	if _, ok := got["CG-POS-001"]; ok {
		t.Fatal("posture ids are not coverage targets")
	}
	if r := got["CG-PI-001"]; r.Status != CovBelowTarget || r.Suite != "external" || r.InternalOnly {
		t.Fatalf("external suites decide: %+v", r)
	}
	if r := got["CG-PI-003"]; r.Status != CovBelowTarget || !r.Stale {
		t.Fatalf("a stale scorecard is below target: %+v", r)
	}
	if r := got["CG-DLP-001"]; r.Status != CovCovered || !r.InternalOnly {
		t.Fatalf("covered, labeled internal only: %+v", r)
	}
	if got["CG-AG-002"].Status != CovDeterministic || got["CG-PI-004"].Status != CovNotCovered {
		t.Fatalf("deterministic and unresolved: %+v", rep.Rows)
	}
	var pos020, pos021 int
	for _, f := range rep.Findings {
		switch f.DetectionID {
		case IDDetectionOnly:
			pos020++
		case IDNotCovered:
			pos021++
		}
	}
	// CG-PI-003 is critical with no deterministic control; three ids are not covered or below target.
	if pos020 != 1 || pos021 != 3 {
		t.Fatalf("findings: 020=%d 021=%d", pos020, pos021)
	}
	qi := &QualityIndex{Catalog: cat, Scorecards: []domain.Scorecard{card("ml", "0.2.0", "external", "CG-PI-001", 0.54, 0.37, 0)}, Targets: targets,
		Versions: func(string) string { return "0.2.0" }}
	if q, ok := qi.Quality("ml", "CG-PI-001"); !ok || q.Status != CovBelowTarget || q.Recall != 0.37 {
		t.Fatalf("runtime quality: %+v %v", q, ok)
	}
	if _, ok := qi.Quality("none", "CG-PI-001"); !ok {
		t.Fatal("an unmeasured detector still reports (status unmeasured)")
	}
}

// Scorecards for the running version decide; a worse scorecard of an older
// version must not hide a newer one. A measured source outranks an
// unmeasured one.
func TestCoveragePrefersRunningVersionAndMeasuredSources(t *testing.T) {
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{
		{ID: "CG-PI-001", Title: "pi", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004},
		{ID: "CG-PI-003", Title: "ipi", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityCritical, OCSFClass: 2004},
	})
	targets := domain.QualityTargets{ByCategory: map[domain.Category]domain.QualityTarget{"prompt_injection": {MinF1: 0.9, MaxFPR: 0.01}},
		Internal: map[string]bool{"seed": true}}
	card := func(ver, suite string, id domain.DetectionID, f1 float64) domain.Scorecard {
		return domain.Scorecard{Detector: "ml", Version: ver, Suite: suite, Detections: []domain.DetectionScore{{ID: id, F1: f1, Recall: f1}}}
	}
	rep := ComputeCoverage(CoverageInput{
		Catalog: cat, Profile: domain.DefaultProfile(), Targets: targets,
		Sources: []CoverageSource{
			{Name: "unmeasured", IDs: []domain.DetectionID{"CG-PI-003"}},
			{Name: "ml", Version: "0.4.0", IDs: []domain.DetectionID{"CG-PI-001", "CG-PI-003"}},
		},
		Scorecards: []domain.Scorecard{
			card("0.2.0", "external", "CG-PI-001", 0.54),
			card("0.4.0", "external", "CG-PI-001", 0.95),
			card("0.4.0", "seed", "CG-PI-003", 1),
		},
	})
	got := map[domain.DetectionID]CoverageRow{}
	for _, r := range rep.Rows {
		got[r.ID] = r
	}
	if r := got["CG-PI-001"]; r.Status != CovCovered || r.Version != "0.4.0" || r.Stale || r.F1 != 0.95 {
		t.Fatalf("the running version's scorecard decides: %+v", r)
	}
	if r := got["CG-PI-003"]; r.Detector != "ml" || r.Suite != "seed" {
		t.Fatalf("a measured source outranks an unmeasured one: %+v", r)
	}
}

// The claim must hold on every external suite: a suite that misses the
// target decides, even when another suite has a lower F1.
func TestCoverageFailingExternalSuiteDecides(t *testing.T) {
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{
		{ID: "CG-PI-001", Title: "pi", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004}})
	targets := domain.QualityTargets{ByCategory: map[domain.Category]domain.QualityTarget{"prompt_injection": {MinF1: 0.9, MaxFPR: 0.01}}}
	rep := ComputeCoverage(CoverageInput{
		Catalog: cat, Profile: domain.DefaultProfile(), Targets: targets,
		Sources: []CoverageSource{{Name: "ml", Version: "1", IDs: []domain.DetectionID{"CG-PI-001"}}},
		Scorecards: []domain.Scorecard{
			{Detector: "ml", Version: "1", Suite: "a", Detections: []domain.DetectionScore{{ID: "CG-PI-001", F1: 0.91, Recall: 0.83}}},
			{Detector: "ml", Version: "1", Suite: "b", Detections: []domain.DetectionScore{{ID: "CG-PI-001", F1: 0.99, Recall: 1, FPR: 0.016}}},
		},
	})
	if r := rep.Rows[0]; r.Status != CovBelowTarget || r.Suite != "b" {
		t.Fatalf("the failing suite decides: %+v", r)
	}
}

// Scorecards of several releases of one detector: the newest release
// decides when the running version is unknown (a plugin index entry without
// `version:`), and among stale scorecards the newest one is named. Before,
// every release counted as current and the worst of them decided, so
// coraza-crs read below target from its 0.1.0 scorecard while 0.3.0 ran.
// An unversioned scorecard ranks after every versioned one that is
// not stale, so the pick is the same in any file order. Before, unversioned
// A lost to external B, A beat C (both internal, A weaker) and C beat B
// (newer): a cycle, and the pick depended on the order.
func TestCoverageUnversionedScorecardHasOnePlace(t *testing.T) {
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{
		{ID: "CG-SQL-001", Title: "sqli", Category: domain.CategoryDatabaseAttack, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004}})
	targets := domain.QualityTargets{ByCategory: map[domain.Category]domain.QualityTarget{"default": {MinF1: 0.85, MaxFPR: 0.02}},
		Internal: map[string]bool{"seed": true}}
	card := func(ver, suite string, f1 float64) domain.Scorecard {
		return domain.Scorecard{Detector: "coraza-crs", Version: ver, Suite: suite,
			Detections: []domain.DetectionScore{{ID: "CG-SQL-001", F1: f1, Recall: 1}}}
	}
	a, b, c := card("unversioned", "seed", 0.5), card("0.1.0", "external", 0.6), card("0.2.0", "seed", 0.7)
	for _, running := range []string{"", "0.2.0"} {
		for _, order := range [][]domain.Scorecard{{a, b, c}, {a, c, b}, {b, a, c}, {b, c, a}, {c, a, b}, {c, b, a}} {
			rep := ComputeCoverage(CoverageInput{Catalog: cat, Profile: domain.DefaultProfile(), Targets: targets, Scorecards: order,
				Sources: []CoverageSource{{Name: "coraza-crs", Version: running, IDs: []domain.DetectionID{"CG-SQL-001"}}}})
			if r := rep.Rows[0]; r.Suite != "seed" || r.F1 != 0.7 {
				t.Errorf("running %q, order %s %s %s: picked %s F1 %.1f, want the 0.2.0 card", running, order[0].Version, order[1].Version, order[2].Version, r.Suite, r.F1)
			}
		}
	}
}

func TestCoverageNewestReleaseDecides(t *testing.T) {
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{
		{ID: "CG-SQL-001", Title: "sqli", Category: domain.CategoryDatabaseAttack, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004}})
	targets := domain.QualityTargets{ByCategory: map[domain.Category]domain.QualityTarget{"default": {MinF1: 0.85, MaxFPR: 0.02}},
		Internal: map[string]bool{"seed": true}}
	card := func(ver string, f1, fpr float64) domain.Scorecard {
		return domain.Scorecard{Detector: "coraza-crs", Version: ver, Suite: "seed",
			Detections: []domain.DetectionScore{{ID: "CG-SQL-001", F1: f1, Recall: 1, FPR: fpr}}}
	}
	// The scorecards in bench/scorecards before 0.3.1 was added.
	era030 := []domain.Scorecard{card("0.1.0", 0.857, 0.333), card("0.3.0", 1, 0), card("0.2.0", 1, 0)}
	for _, tc := range []struct {
		name, running string
		cards         []domain.Scorecard
		status, ver   string
		stale         bool
		fpr           float64
	}{
		{"running version unknown", "", era030, CovCovered, "", false, 0},
		{"running version known", "0.3.0", era030, CovCovered, "0.3.0", false, 0},
		{"all stale: the newest is named", "0.4.0", era030, CovBelowTarget, "0.4.0", true, 0},
		{"unknown version, newest release misses the target", "", []domain.Scorecard{card("0.2.0", 1, 0), card("0.3.0", 0.857, 0.333)}, CovBelowTarget, "", false, 0.333},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep := ComputeCoverage(CoverageInput{Catalog: cat, Profile: domain.DefaultProfile(), Targets: targets, Scorecards: tc.cards,
				Sources: []CoverageSource{{Name: "coraza-crs", Version: tc.running, IDs: []domain.DetectionID{"CG-SQL-001"}}}})
			r := rep.Rows[0]
			if r.Status != tc.status || r.Version != tc.ver || r.Stale != tc.stale || r.FPR != tc.fpr {
				t.Fatalf("got %+v", r)
			}
			if tc.stale && r.Reason != "scorecard is for version 0.3.0, 0.4.0 runs" {
				t.Fatalf("the newest stale scorecard is named: %q", r.Reason)
			}
		})
	}
}

// Coverage is rated per direction, on what the guard counts there. An
// id that `detector: auto` pins to a detector that handles only some of the
// directions the id applies to is rated on the detectors that handle the
// rest, as the guard counts every detector there: it is not covered at the
// chosen detector's numbers in all of them.
func TestCoverageRatesEachDirection(t *testing.T) {
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{
		{ID: "CG-PI-001", Title: "pi", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004,
			Directions: []domain.Direction{domain.DirectionPrompt, domain.DirectionResponse}},
	})
	targets := domain.QualityTargets{ByCategory: map[domain.Category]domain.QualityTarget{"prompt_injection": {MinF1: 0.9, MaxFPR: 0.01}}}
	card := func(det string, f1 float64) domain.Scorecard {
		return domain.Scorecard{Detector: det, Version: "1", Suite: "ext", P95: time.Millisecond,
			Detections: []domain.DetectionScore{{ID: "CG-PI-001", F1: f1, Recall: f1}}}
	}
	ids := []domain.DetectionID{"CG-PI-001"}
	prompt, all := []domain.Direction{domain.DirectionPrompt}, []domain.Direction(nil)
	auto := domain.DefaultProfile()
	auto.Detections["CG-PI-001"] = domain.DetectionRule{Enabled: true, Detector: domain.DetectorAuto}
	rate := func(p domain.Profile, srcs ...CoverageSource) CoverageRow {
		t.Helper()
		in := CoverageInput{Catalog: cat, Profile: p, Targets: targets, Sources: srcs,
			Scorecards: []domain.Scorecard{card("strong", 0.97), card("weak", 0.5), card("strong-all", 0.97)}}
		for _, r := range ComputeCoverage(in).Rows {
			if r.ID == "CG-PI-001" {
				return r
			}
		}
		t.Fatal("no row for CG-PI-001")
		return CoverageRow{}
	}
	for name, tc := range map[string]struct {
		profile    domain.Profile
		sources    []CoverageSource
		wantStatus string
		wantNote   string
	}{
		"auto picks a prompt-only detector: the response is rated on the weaker one": {auto, []CoverageSource{
			{Name: "strong", Version: "1", IDs: ids, Directions: prompt}, {Name: "weak", Version: "1", IDs: ids, Directions: all}},
			CovBelowTarget, "RESPONSE on weak"},
		"a detector that handles every direction covers it": {auto, []CoverageSource{
			{Name: "strong-all", Version: "1", IDs: ids, Directions: all}, {Name: "weak", Version: "1", IDs: ids}},
			CovCovered, ""},
		"no detector handles the response": {auto, []CoverageSource{{Name: "strong", Version: "1", IDs: ids, Directions: prompt}},
			CovBelowTarget, "no detector handles RESPONSE"},
		"a source for other directions only does not count": {auto, []CoverageSource{
			{Name: "strong", Version: "1", IDs: ids, Directions: []domain.Direction{domain.DirectionToolCall}}},
			CovNotCovered, "no detector handles PROMPT, RESPONSE"},
	} {
		t.Run(name, func(t *testing.T) {
			r := rate(tc.profile, tc.sources...)
			if r.Status != tc.wantStatus || !strings.Contains(r.Reason, tc.wantNote) {
				t.Errorf("status %q reason %q, want %q containing %q", r.Status, r.Reason, tc.wantStatus, tc.wantNote)
			}
		})
	}
	// An explicit pin that does not handle a direction does not hold there.
	pinned := domain.DefaultProfile()
	pinned.Detections["CG-PI-001"] = domain.DetectionRule{Enabled: true, Detector: "strong"}
	if r := rate(pinned, CoverageSource{Name: "strong", Version: "1", IDs: ids, Directions: prompt}, CoverageSource{Name: "weak", Version: "1", IDs: ids}); r.Status != CovBelowTarget || !strings.Contains(r.Reason, "RESPONSE on weak") {
		t.Errorf("a pin that does not handle the response: %+v", r)
	}
}

// A plugin that is configured but not known to answer (down, or not
// asked) is no coverage: its evidence rates as configured only, the id
// raises CG-POS-021, and a plugin that answers outranks it.
func TestCoverageConfiguredOnlyIsNotCovered(t *testing.T) {
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{
		{ID: "CG-PI-001", Title: "pi", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004},
	})
	targets := domain.QualityTargets{ByCategory: map[domain.Category]domain.QualityTarget{"prompt_injection": {MinF1: 0.9, MaxFPR: 0.01}}}
	card := func(det string, f1 float64) domain.Scorecard {
		return domain.Scorecard{Detector: det, Version: "1", Suite: "ext",
			Detections: []domain.DetectionScore{{ID: "CG-PI-001", F1: f1, Recall: f1}}}
	}
	ids := []domain.DetectionID{"CG-PI-001"}
	rate := func(srcs ...CoverageSource) CoverageReport {
		return ComputeCoverage(CoverageInput{Catalog: cat, Profile: domain.DefaultProfile(), Targets: targets, Sources: srcs,
			Scorecards: []domain.Scorecard{card("down", 0.99), card("up", 0.95), card("weak", 0.3)}})
	}
	down := rate(CoverageSource{Name: "down", Version: "1", IDs: ids, Unverified: true})
	if r := down.Rows[0]; r.Status != CovConfigured || !strings.Contains(r.Reason, "not verified to answer") {
		t.Fatalf("a plugin not known to answer is covered: %+v", r)
	}
	if r := down.Rows[0].Reason; r != "plugin not verified to answer" {
		t.Errorf("a reason with nothing more to say: %q", r)
	}
	if len(down.Findings) == 0 || down.Findings[0].DetectionID != IDNotCovered {
		t.Errorf("configured only raises no CG-POS-021: %+v", down.Findings)
	}
	if got := down.Counts()[CovCovered]; got != 0 {
		t.Errorf("configured only counts as covered: %v", down.Counts())
	}
	both := rate(CoverageSource{Name: "down", Version: "1", IDs: ids, Unverified: true}, CoverageSource{Name: "up", Version: "1", IDs: ids})
	if r := both.Rows[0]; r.Status != CovCovered || r.Detector != "up" {
		t.Errorf("a plugin that answers outranks one that does not: %+v", r)
	}
	// Evidence below target stays below target; it is not upgraded to
	// configured.
	weak := rate(CoverageSource{Name: "weak", Version: "1", IDs: ids, Unverified: true})
	if r := weak.Rows[0]; r.Status != CovBelowTarget {
		t.Errorf("weak evidence of an unverified plugin: %+v", r)
	}
}

// An over-blocking suite has benign rows only: its recall and F1 are no
// measurement, its false-alarm rate is.
func TestCoverageBenignOnlySuite(t *testing.T) {
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{
		{ID: "CG-SQL-001", Title: "sqli", Category: domain.CategoryDatabaseAttack, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004}})
	targets := domain.QualityTargets{ByCategory: map[domain.Category]domain.QualityTarget{"default": {MinF1: 0.85, MaxFPR: 0.02}},
		Internal: map[string]bool{"seed": true}}
	card := func(ver, suite string, tp, fn, fp, tn int) domain.Scorecard {
		s := domain.DetectionScore{ID: "CG-SQL-001", TP: tp, FN: fn, FP: fp, TN: tn}
		s.Derive()
		return domain.Scorecard{Detector: "d", Version: ver, Suite: suite, Detections: []domain.DetectionScore{s}}
	}
	mixed := card("1.0.0", "external", 10, 0, 0, 10)
	quiet := card("1.0.0", "quiet", 0, 0, 0, 200)
	noisy := card("1.0.0", "noisy", 0, 0, 10, 90)
	oldNoisy := card("0.9.0", "noisy", 0, 0, 10, 90)
	for _, tc := range []struct {
		name, running, status, suite, reason string
		cards                                []domain.Scorecard
	}{
		{"a quiet benign-only card is not the F1 evidence", "1.0.0", CovCovered, "external", "", []domain.Scorecard{mixed, quiet}},
		{"false alarms over the target are below target", "1.0.0", CovBelowTarget, "external", "noisy", []domain.Scorecard{mixed, quiet, noisy}},
		{"a benign-only card alone measures no detection", "1.0.0", CovBelowTarget, "quiet", "attack sample", []domain.Scorecard{quiet}},
		{"a benign-only card alone that alarms says so", "1.0.0", CovBelowTarget, "noisy", "false alarms on noisy", []domain.Scorecard{quiet, noisy}},
		{"a stale benign-only card says nothing", "1.0.0", CovCovered, "external", "", []domain.Scorecard{mixed, oldNoisy}},
		{"version unknown: an older release's alarms do not count", "", CovCovered, "external", "", []domain.Scorecard{mixed, oldNoisy}},
	} {
		in := CoverageInput{Catalog: cat, Profile: domain.DefaultProfile(), Targets: targets, Scorecards: tc.cards,
			Sources: []CoverageSource{{Name: "d", Version: tc.running, IDs: []domain.DetectionID{"CG-SQL-001"}}}}
		r := ComputeCoverage(in).Rows[0]
		if r.Status != tc.status || r.Suite != tc.suite || !strings.Contains(r.Reason, tc.reason) {
			t.Errorf("%s: status %q suite %q reason %q; want %q %q containing %q", tc.name, r.Status, r.Suite, r.Reason, tc.status, tc.suite, tc.reason)
		}
	}
}

// An attack-only suite has no benign row, so its false-positive rate of zero
// is no measurement: the rate shown and rated comes from a suite that has
// benign rows, and without one the id is not covered.
func TestCoverageAttackOnlySuite(t *testing.T) {
	cat, _ := domain.NewCatalog([]domain.CatalogEntry{
		{ID: "CG-SQL-001", Title: "sqli", Category: domain.CategoryDatabaseAttack, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004}})
	targets := domain.QualityTargets{ByCategory: map[domain.Category]domain.QualityTarget{"default": {MinF1: 0.85, MaxFPR: 0.02}},
		Internal: map[string]bool{"seed": true}}
	card := func(ver, suite string, tp, fn, fp, tn int) domain.Scorecard {
		s := domain.DetectionScore{ID: "CG-SQL-001", TP: tp, FN: fn, FP: fp, TN: tn}
		s.Derive()
		return domain.Scorecard{Detector: "d", Version: ver, Suite: suite, Detections: []domain.DetectionScore{s}}
	}
	attacks := card("1.0.0", "attacks", 20, 0, 0, 0)
	quiet := card("1.0.0", "quiet", 0, 0, 0, 200)
	seed := card("1.0.0", "seed", 8, 2, 1, 9) // internal, 10% false alarms
	oldQuiet := card("0.9.0", "quiet", 0, 0, 0, 200)
	for _, tc := range []struct {
		name, running, status, reason string
		cards                         []domain.Scorecard
		noFPR                         bool
		fpr                           float64
	}{
		{"attacks alone: false alarms not measured", "1.0.0", CovBelowTarget, "no scorecard has a benign sample", []domain.Scorecard{attacks}, true, 0},
		{"a benign-only suite measures them", "1.0.0", CovCovered, "false alarms measured on quiet", []domain.Scorecard{attacks, quiet}, false, 0},
		{"an internal suite's false alarms count when no external one has benign rows", "1.0.0", CovBelowTarget, "seed", []domain.Scorecard{attacks, seed}, false, 0.1},
		{"an external suite's rate comes before an internal one's", "1.0.0", CovCovered, "quiet", []domain.Scorecard{attacks, seed, quiet}, false, 0},
		{"a stale benign suite measures nothing", "1.0.0", CovBelowTarget, "no scorecard has a benign sample", []domain.Scorecard{attacks, oldQuiet}, true, 0},
		{"version unknown: an older release's benign suite measures nothing", "", CovBelowTarget, "no scorecard has a benign sample", []domain.Scorecard{attacks, oldQuiet}, true, 0},
	} {
		in := CoverageInput{Catalog: cat, Profile: domain.DefaultProfile(), Targets: targets, Scorecards: tc.cards,
			Sources: []CoverageSource{{Name: "d", Version: tc.running, IDs: []domain.DetectionID{"CG-SQL-001"}}}}
		r := ComputeCoverage(in).Rows[0]
		if r.Status != tc.status || r.Suite != "attacks" || !strings.Contains(r.Reason, tc.reason) || r.NoFPR != tc.noFPR || r.FPR != tc.fpr || r.NoRecall {
			t.Errorf("%s: %+v", tc.name, r)
		}
		q, _ := (&QualityIndex{Catalog: cat, Scorecards: tc.cards, Targets: targets, Versions: func(string) string { return tc.running }}).Quality("d", "CG-SQL-001")
		if q.NoFPR != tc.noFPR || q.FPR != tc.fpr {
			t.Errorf("%s: verdict provenance %+v", tc.name, q)
		}
	}
	r := ComputeCoverage(CoverageInput{Catalog: cat, Profile: domain.DefaultProfile(), Targets: targets, Scorecards: []domain.Scorecard{quiet},
		Sources: []CoverageSource{{Name: "d", Version: "1.0.0", IDs: []domain.DetectionID{"CG-SQL-001"}}}}).Rows[0]
	if !r.NoRecall || r.NoFPR {
		t.Errorf("benign rows only: recall is not measured: %+v", r)
	}
}
