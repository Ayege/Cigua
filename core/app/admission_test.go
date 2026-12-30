package app

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

func TestBringYourOwnBuild(t *testing.T) {
	for v, want := range map[string]bool{
		"0.4.0": false, "": false, "0.4.0+byo.1a2b3c4d": true, "0.4.0+BYO.x": true, "1.0+build.byo": true,
		"0.4.0+byox": false, "0.4.0-byo": false, "byo": false,
	} {
		if got := domain.BringYourOwnBuild(v); got != want {
			t.Errorf("%q: %v, want %v", v, got, want)
		}
	}
	if domain.BringYourOwn("", "0.4.0") != "" || domain.BringYourOwn("rejected by the plugin index: x", "0.4.0") == "" ||
		!strings.Contains(domain.BringYourOwn("", "0.4.0+byo.ab"), "0.4.0+byo.ab") {
		t.Error("BringYourOwn: the index reason first, then the build")
	}
}

var piTargets = domain.QualityTargets{ByCategory: map[domain.Category]domain.QualityTarget{"default": {MinF1: 0.9, MaxFPR: 0.01}}}

// A swapped model (a +byo build) is never credited with the scorecards of
// the build Cigua measured, in coverage or in `detector: auto`; an
// operator's scorecard of the exact build counts, labelled as theirs.
func TestBringYourOwnBuildIsNotCreditedWithCiguaScores(t *testing.T) {
	cat := testCatalog(t)
	cards := []domain.Scorecard{card("ml", "0.4.0", "CG-PI-001", 0.95, 0.005, 10*time.Millisecond),
		card("ml", "unversioned", "CG-PI-001", 0.95, 0.005, 10*time.Millisecond),
		card("other", "1.0", "CG-PI-001", 0.80, 0.02, 10*time.Millisecond)}
	p := domain.DefaultProfile()
	p.Detections["CG-PI-001"] = domain.DetectionRule{Enabled: true, Threshold: 0.5, Detector: domain.DetectorAuto}
	byo := CoverageSource{Name: "ml", Version: "0.4.0+byo.1a2b3c4d", IDs: []domain.DetectionID{"CG-PI-001"}}
	other := CoverageSource{Name: "other", Version: "1.0", IDs: []domain.DetectionID{"CG-PI-001"}}
	in := CoverageInput{Catalog: cat, Profile: p, Sources: []CoverageSource{byo, other}, Scorecards: cards, Targets: piTargets}

	if got := SelectDetectors(in).Rule("CG-PI-001").Detector; got != "other" {
		t.Fatalf("auto picks %q, want the measured detector, never the +byo build on 0.4.0's scorecard", got)
	}
	in.Sources = []CoverageSource{byo}
	if got := SelectDetectors(in).Rule("CG-PI-001").Detector; got != domain.DetectorAuto {
		t.Fatalf("auto picks %q on a scorecard of another build", got)
	}
	row := piRow(t, ComputeCoverage(in))
	if row.Suite != "" || row.Status != CovBelowTarget || row.BringYourOwn == "" || !strings.Contains(row.Reason, "no scorecard for this exact build") {
		t.Fatalf("coverage shows the default build's numbers for the +byo build: %+v", row)
	}
	// The operator measured the exact build: it counts, and says whose it is.
	in.Scorecards = append(in.Scorecards, card("ml", "0.4.0+byo.1a2b3c4d", "CG-PI-001", 0.93, 0.004, 10*time.Millisecond))
	if got := SelectDetectors(in).Rule("CG-PI-001").Detector; got != "ml" {
		t.Fatalf("auto ignores the operator's scorecard of the exact build: %q", got)
	}
	row = piRow(t, ComputeCoverage(in))
	if row.Status != CovCovered || row.F1 != 0.93 || !strings.Contains(row.Reason, "the operator's to stand behind") {
		t.Fatalf("an operator's scorecard is not labelled: %+v", row)
	}
	// A plugin the index does not admit counts no unversioned scorecard
	// either: only one of its exact version, which Cigua never ships.
	in.Sources = []CoverageSource{{Name: "ml", Version: "0.3.9", IDs: []domain.DetectionID{"CG-PI-001"}, NotAdmitted: "not in the plugin index"}}
	in.Scorecards = cards[:2]
	if row = piRow(t, ComputeCoverage(in)); row.Suite != "" || row.BringYourOwn != "not in the plugin index" {
		t.Fatalf("an unlisted plugin is credited with Cigua's scorecards: %+v", row)
	}
	// A plugin of unknown version is unmeasured, not matched to any card.
	in.Sources[0].Version = ""
	if row = piRow(t, ComputeCoverage(in)); row.Suite != "" {
		t.Fatalf("an unlisted plugin of unknown version matched a scorecard: %+v", row)
	}
}

// `detector: auto` never picks a detector on a scorecard of another
// version: its latency and quality were measured for something else.
func TestAutoSkipsStaleScorecards(t *testing.T) {
	p := domain.DefaultProfile()
	p.Detections["CG-PI-001"] = domain.DetectionRule{Enabled: true, Threshold: 0.5, Detector: domain.DetectorAuto}
	in := CoverageInput{Catalog: testCatalog(t), Profile: p, Targets: piTargets,
		Sources:    []CoverageSource{{Name: "ml", Version: "0.5.0", IDs: []domain.DetectionID{"CG-PI-001"}}},
		Scorecards: []domain.Scorecard{card("ml", "0.4.0", "CG-PI-001", 0.95, 0.005, 10*time.Millisecond)}}
	if got := SelectDetectors(in).Rule("CG-PI-001").Detector; got != domain.DetectorAuto {
		t.Fatalf("auto picked %q on a stale scorecard", got)
	}
	in.Sources[0].Version = "0.4.0"
	if got := SelectDetectors(in).Rule("CG-PI-001").Detector; got != "ml" {
		t.Fatalf("auto skipped the current scorecard: %q", got)
	}
}

// The three kinds of bring-your-own detector, and an admitted one.
func admissionSources() []CoverageSource {
	pi := []domain.DetectionID{"CG-PI-001"}
	return []CoverageSource{
		{Name: "unlisted", Version: "1.0", IDs: pi, NotAdmitted: "not in the plugin index"},
		{Name: "rejected", Version: "1.0", IDs: pi, NotAdmitted: "rejected by the plugin index: Llama licence", Acknowledged: "licence accepted by legal"},
		{Name: "swapped", Version: "0.4.0+byo.1a2b3c4d", IDs: []domain.DetectionID{"CG-PI-001", "CG-AG-001"}},
		{Name: "admitted", Version: "2.0", IDs: []domain.DetectionID{"CG-DLP-001"}},
	}
}

// any mode: each bring-your-own detector is a low CG-POS-030 finding with
// its reason, information once acknowledged; nothing is refused. admitted
// mode: the acknowledgement lifts nothing, each id left with no admitted
// detector is a medium CG-POS-028 risk, and coverage says "refused".
func TestReviewBringYourOwnDetectors(t *testing.T) {
	cat := testCatalog(t)
	for _, mode := range []domain.DetectorSource{domain.DetectorSourceAny, domain.DetectorSourceAdmitted} {
		t.Run(string(mode), func(t *testing.T) {
			p := domain.DefaultProfile()
			p.Name, p.DetectorSource = "prof", mode
			p.Detections["CG-PI-001"] = domain.DetectionRule{Enabled: true, Threshold: 0.5}
			fs := ReviewConfig(ProtectionConfig{Profiles: []domain.Profile{p}, Sources: admissionSources(), Catalog: cat})
			byo := map[string]domain.Finding{}
			var risks []domain.Finding
			for _, f := range fs {
				switch f.DetectionID {
				case IDBringYourOwn:
					byo[f.Resource.Name] = f
				case IDWeakProtection:
					if f.Attributes["setting"] == "spec.detectors.source" {
						risks = append(risks, f)
					}
				}
			}
			if len(byo) != 3 || byo["admitted"].DetectionID != "" {
				t.Fatalf("CG-POS-030 for %v, want unlisted, rejected and swapped", byo)
			}
			if byo["unlisted"].Severity != domain.SeverityLow || byo["swapped"].Severity != domain.SeverityLow ||
				byo["rejected"].Severity != domain.SeverityInfo || !strings.Contains(byo["rejected"].Message, "Llama licence") {
				t.Errorf("severities or reasons: %+v", byo)
			}
			rows := map[domain.DetectionID]CoverageRow{}
			for _, r := range ComputeCoverage(CoverageInput{Catalog: cat, Profile: p, Sources: admissionSources(), Targets: piTargets}).Rows {
				rows[r.ID] = r
			}
			if mode == domain.DetectorSourceAny {
				if len(risks) != 0 || strings.Contains(rows["CG-PI-001"].Reason, "refused") || rows["CG-PI-001"].Refused || rows["CG-PI-001"].BringYourOwn == "" {
					t.Errorf("any mode refuses or misses the label: risks %v, row %+v", risks, rows["CG-PI-001"])
				}
				return
			}
			if len(risks) != 2 || risks[0].Severity != domain.SeverityMedium {
				t.Fatalf("admitted mode: %v, want medium risks for CG-AG-001 and CG-PI-001", risks)
			}
			if !strings.Contains(risks[1].Message, "CG-PI-001 has no admitted detector") || !strings.Contains(risks[1].Message, "rejected (rejected by the plugin index: Llama licence)") {
				t.Errorf("risk message: %s", risks[1].Message)
			}
			r := rows["CG-PI-001"]
			if r.Status != CovNotCovered || !r.Refused || !strings.HasPrefix(r.Reason, "refused: not admitted (") {
				t.Errorf("admitted mode, coverage: %+v", r)
			}
			if rows["CG-DLP-001"].Detector != "admitted" || rows["CG-DLP-001"].Refused {
				t.Errorf("the admitted detector still rates its id: %+v", rows["CG-DLP-001"])
			}
		})
	}
}

// A source is Cigua's evidence only when Cigua admits it and no profile
// refuses it: a bring-your-own detector never is, whatever the profile, and
// under an admitted-only profile one whose build is not known is not either.
func TestUncredited(t *testing.T) {
	strict := domain.DefaultProfile()
	strict.Name, strict.DetectorSource = "strict", domain.DetectorSourceAdmitted
	srcs := map[string]CoverageSource{}
	for _, s := range admissionSources() {
		srcs[s.Name] = s
	}
	srcs["not asked"] = CoverageSource{Name: "ref", Version: "0.5.0", IDs: []domain.DetectionID{"CG-SQL-001"}, Unverified: true}
	for _, tc := range []struct {
		source   string
		profiles []domain.Profile
		want     string
	}{
		{"admitted", nil, ""},
		{"admitted", []domain.Profile{domain.DefaultProfile(), strict}, ""},
		{"not asked", nil, ""},
		{"not asked", []domain.Profile{domain.DefaultProfile(), strict}, "refused: not admitted (" + Undescribed + "; spec.detectors.source: admitted) in profile strict"},
		{"unlisted", nil, "bring your own: not in the plugin index"},
		{"rejected", nil, "bring your own: rejected by the plugin index: Llama licence"},
		{"swapped", []domain.Profile{strict}, "bring your own: bring-your-own build 0.4.0+byo.1a2b3c4d"},
	} {
		if got := Uncredited(srcs[tc.source], tc.profiles); !strings.HasPrefix(got, tc.want) || tc.want == "" && got != "" {
			t.Errorf("%s under %d profile(s): %q, want %q", tc.source, len(tc.profiles), got, tc.want)
		}
	}
}

// spec.detectors.source covers detectors only (ADR-0079, decision 9): a
// Scanner plugin Cigua does not admit is labelled bring your own with the
// index's reason, but an admitted-only profile never refuses it, so its id
// is rated on it, `detector: auto` may pick it on its own exact-build
// scorecard, and the review finds no id left without an admitted detector
// for it. Compliance evidence still never credits it, and credits an
// admitted scanner of the plugins file that cannot be asked. The detector
// beside it is still refused.
func TestAdmittedOnlyNeverRefusesAScanner(t *testing.T) {
	cat := testCatalog(t)
	strict := domain.DefaultProfile()
	strict.Name, strict.DetectorSource = "strict", domain.DetectorSourceAdmitted
	strict.Detections["CG-SC-001"] = domain.DetectionRule{Enabled: true, Detector: domain.DetectorAuto}
	scanner := CoverageSource{Name: "fickling", Version: "0.1.3", Kind: "Scanner", IDs: []domain.DetectionID{"CG-SC-001"},
		NotAdmitted: "listed in the plugin index as candidate, not reference", Unverified: true}
	ref := CoverageSource{Name: "pickle", Kind: "Scanner", IDs: []domain.DetectionID{"CG-SC-001"}, Unverified: true}
	detector := CoverageSource{Name: "unlisted", Version: "1.0", IDs: []domain.DetectionID{"CG-PI-001"}, NotAdmitted: "not in the plugin index"}
	srcs := []CoverageSource{scanner, detector}
	in := CoverageInput{Catalog: cat, Profile: strict, Sources: srcs, Targets: piTargets}
	rows := map[domain.DetectionID]CoverageRow{}
	for _, r := range ComputeCoverage(in).Rows {
		rows[r.ID] = r
	}
	if r := rows["CG-SC-001"]; r.Refused || strings.Contains(r.Reason, "refused") || r.Detector != "fickling" || r.BringYourOwn != scanner.NotAdmitted {
		t.Errorf("a bring-your-own scanner under admitted is refused or not labelled: %+v", r)
	}
	if r := rows["CG-PI-001"]; !r.Refused {
		t.Errorf("the bring-your-own detector beside it is not refused: %+v", r)
	}
	if risks := ReviewAdmitted(cat, strict, srcs); len(risks) != 1 || !strings.HasPrefix(risks[0].Message, "CG-PI-001 has no admitted detector") {
		t.Errorf("review under admitted: %+v", risks)
	}
	if why := Refusal(strict, scanner); why != "" {
		t.Errorf("Refusal of a scanner: %q", why)
	}
	in.Scorecards = []domain.Scorecard{{Detector: "fickling", Version: "0.1.3", Suite: "own", P95: time.Millisecond,
		Detections: []domain.DetectionScore{{ID: "CG-SC-001", TP: 9, FN: 1, TN: 10}}}}
	if got := SelectDetectors(in).Detections["CG-SC-001"].Detector; got != "fickling" {
		t.Errorf("detector: auto under admitted skips the scanner's own exact-build scorecard: %q", got)
	}
	if why := Uncredited(scanner, []domain.Profile{strict}); why != "bring your own: "+scanner.NotAdmitted {
		t.Errorf("evidence credits a bring-your-own scanner: %q", why)
	}
	if why := Uncredited(ref, []domain.Profile{strict}); why != "" {
		t.Errorf("evidence refuses an admitted scanner it cannot ask: %q", why)
	}
	fs := ReviewDetectors(srcs)
	if len(fs) != 2 || fs[0].Resource.Name != "fickling" || strings.Contains(fs[0].Remediation, "refuses it") || !strings.Contains(fs[1].Remediation, "refuses it") {
		t.Errorf("CG-POS-030 remediation: %+v", fs)
	}
}

// admitted mode in the guard: a refused detector gets no traffic, the ids
// only it checks are unchecked, so the failure mode applies; an admitted
// detector still runs and decides; an undescribed plugin is refused until it
// says what it is. any mode sends all of them traffic.
func TestInspectRefusesWhatIsNotAdmitted(t *testing.T) {
	pi, dlp := []domain.DetectionID{"CG-PI-001"}, []domain.DetectionID{"CG-DLP-001"}
	for name, tc := range map[string]struct {
		refused ports.DetectorRef
	}{
		"unlisted":    {ports.DetectorRef{Name: "byo", Version: "1.0", Detections: pi, NotAdmitted: "not in the plugin index"}},
		"rejected":    {ports.DetectorRef{Name: "byo", Version: "1.0", Detections: pi, NotAdmitted: "rejected by the plugin index: no release in 6 months"}},
		"+byo":        {ports.DetectorRef{Name: "byo", Version: "0.4.0+byo.1a2b3c4d", Detections: pi}},
		"undescribed": {ports.DetectorRef{Name: "byo"}},
	} {
		for _, mode := range []domain.DetectorSource{domain.DetectorSourceAny, domain.DetectorSourceAdmitted} {
			t.Run(name+"/"+string(mode), func(t *testing.T) {
				var mu sync.Mutex
				var ran []string
				run := func(n string, ids []domain.DetectionID, score float64) fakes.DetectorFunc {
					f := detector(ids, score, "")
					return func(ctx context.Context, c domain.Content) (ports.DetectResult, error) {
						mu.Lock()
						ran = append(ran, n)
						mu.Unlock()
						return f(ctx, c)
					}
				}
				refs := []ports.DetectorRef{tc.refused, {Name: "admitted", Version: "2.0", Detections: dlp}}
				funcs := map[string]fakes.DetectorFunc{"byo": run("byo", pi, 0), "admitted": run("admitted", dlp, 0.9)}
				uc, _ := newInspect(t, &fakes.Detectors{Refs: refs, Funcs: funcs}, &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleRuntimeDecision: runtimePolicy}})
				p := domain.DefaultProfile()
				p.DetectorSource = mode
				p.Detections["CG-PI-001"] = domain.DetectionRule{Enabled: true, Action: domain.ActionBlock, Threshold: 0.5}
				p.Detections["CG-DLP-001"] = domain.DetectionRule{Enabled: true, Action: domain.ActionFlag, ActionSet: true, Threshold: 0.5}
				v, err := uc.Inspect(context.Background(), p, domain.Content{RequestID: "r", Direction: domain.DirectionToolResult, Body: []byte("x")})
				if err != nil {
					t.Fatal(err)
				}
				slices.Sort(ran)
				if mode == domain.DetectorSourceAny {
					if !slices.Equal(ran, []string{"admitted", "byo"}) || slices.Contains(v.FailedDetectors, "byo") {
						t.Fatalf("any mode: ran %v, failed %v", ran, v.FailedDetectors)
					}
					return
				}
				if !slices.Equal(ran, []string{"admitted"}) {
					t.Fatalf("admitted mode sent traffic to %v", ran)
				}
				if !slices.Contains(v.FailedDetectors, "byo") || v.Action != domain.ActionBlock { // tool results fail closed
					t.Fatalf("the refused detector's ids are not unchecked: %s, failed %v, reasons %v", v.Action, v.FailedDetectors, v.Reasons)
				}
				if !slices.ContainsFunc(v.Reasons, func(r string) bool { return strings.Contains(r, "detector byo refused: not admitted (") }) {
					t.Errorf("reasons do not say why: %v", v.Reasons)
				}
				if len(v.Detections) != 1 || v.Detections[0].ID != "CG-DLP-001" {
					t.Errorf("the admitted detector does not decide: %+v", v.Detections)
				}
			})
		}
	}
}

// admitted mode: a refused detector whose ids an admitted detector also
// checks leaves nothing unchecked, so nothing fails.
func TestRefusedDetectorCoveredByAnAdmittedOne(t *testing.T) {
	pi := []domain.DetectionID{"CG-PI-001"}
	refs := []ports.DetectorRef{{Name: "byo", Version: "1.0+byo.aa", Detections: pi}, {Name: "admitted", Version: "2.0", Detections: pi}}
	funcs := map[string]fakes.DetectorFunc{"byo": detector(pi, 0.9, ""), "admitted": detector(pi, 0, "")}
	uc, _ := newInspect(t, &fakes.Detectors{Refs: refs, Funcs: funcs}, &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleRuntimeDecision: runtimePolicy}})
	p := domain.DefaultProfile()
	p.DetectorSource = domain.DetectorSourceAdmitted
	p.Detections["CG-PI-001"] = domain.DetectionRule{Enabled: true, Action: domain.ActionBlock, Threshold: 0.5}
	v, err := uc.Inspect(context.Background(), p, domain.Content{RequestID: "r", Direction: domain.DirectionPrompt, Body: []byte("x")})
	if err != nil {
		t.Fatal(err)
	}
	if len(v.FailedDetectors) != 0 || v.Action != domain.ActionAllow {
		t.Fatalf("the refused detector decided or failed: %s, failed %v", v.Action, v.FailedDetectors)
	}
}

func piRow(t *testing.T, rep CoverageReport) CoverageRow {
	t.Helper()
	for _, r := range rep.Rows {
		if r.ID == "CG-PI-001" {
			return r
		}
	}
	t.Fatal("no CG-PI-001 row")
	return CoverageRow{}
}

// Verdicts carry measured quality only for the build that was measured: an
// unlisted plugin and a +byo build read as unmeasured on another build's
// scorecard (ADR-0079).
func TestQualityOfBringYourOwnDetectors(t *testing.T) {
	cards := []domain.Scorecard{card("ml", "0.4.0", "CG-PI-001", 0.95, 0.005, time.Millisecond)}
	for name, tc := range map[string]struct {
		version, notAdmitted, want string
	}{
		"admitted":                  {"0.4.0", "", CovCovered},
		"+byo build":                {"0.4.0+byo.1a2b3c4d", "", "unmeasured"},
		"unlisted":                  {"0.4.0", "not in the plugin index", CovCovered}, // the exact build was measured
		"unlisted, another version": {"0.4.1", "not in the plugin index", "unmeasured"},
	} {
		q := &QualityIndex{Catalog: testCatalog(t), Scorecards: cards, Targets: piTargets,
			Versions: func(string) string { return tc.version }, NotAdmitted: func(string) string { return tc.notAdmitted }}
		if got, _ := q.Quality("ml", "CG-PI-001"); got.Status != tc.want {
			t.Errorf("%s: %+v, want %s", name, got, tc.want)
		}
	}
}

// admitted mode: a shadow detector Cigua does not admit gets no traffic
// either, and never counts as failed (a shadow never decides); an admitted
// shadow still runs. any mode runs both.
func TestRefusedShadowGetsNoTraffic(t *testing.T) {
	pi := []domain.DetectionID{"CG-PI-001"}
	for _, mode := range []domain.DetectorSource{domain.DetectorSourceAny, domain.DetectorSourceAdmitted} {
		t.Run(string(mode), func(t *testing.T) {
			var mu sync.Mutex
			ran := map[string]int{}
			run := func(n string) fakes.DetectorFunc {
				f := detector(pi, 0.9, "")
				return func(ctx context.Context, c domain.Content) (ports.DetectResult, error) {
					mu.Lock()
					ran[n]++
					mu.Unlock()
					return f(ctx, c)
				}
			}
			refs := []ports.DetectorRef{{Name: "live", Version: "2.0", Detections: pi},
				{Name: "byo-shadow", Version: "1.0", Detections: pi, Shadow: true, Replaces: "live", NotAdmitted: "not in the plugin index"},
				{Name: "admitted-shadow", Version: "1.0", Detections: pi, Shadow: true}}
			funcs := map[string]fakes.DetectorFunc{"live": run("live"), "byo-shadow": run("byo-shadow"), "admitted-shadow": run("admitted-shadow")}
			uc, _ := newInspect(t, &fakes.Detectors{Refs: refs, Funcs: funcs}, &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleRuntimeDecision: runtimePolicy}})
			p := domain.DefaultProfile()
			p.DetectorSource = mode
			p.Detections["CG-PI-001"] = domain.DetectionRule{Enabled: true, Action: domain.ActionBlock, Threshold: 0.5}
			v, err := uc.Inspect(context.Background(), p, domain.Content{RequestID: "r", Direction: domain.DirectionPrompt, Body: []byte("x")})
			if err != nil {
				t.Fatal(err)
			}
			uc.WaitShadow()
			mu.Lock()
			defer mu.Unlock()
			want := map[string]int{"live": 1, "byo-shadow": 1, "admitted-shadow": 1}
			if mode == domain.DetectorSourceAdmitted {
				delete(want, "byo-shadow")
			}
			if len(ran) != len(want) || ran["live"] != 1 || ran["admitted-shadow"] != 1 || ran["byo-shadow"] != want["byo-shadow"] {
				t.Fatalf("ran %v, want %v", ran, want)
			}
			if slices.Contains(v.FailedDetectors, "byo-shadow") || v.Action != domain.ActionBlock {
				t.Fatalf("a refused shadow changed the live verdict: %s, failed %v", v.Action, v.FailedDetectors)
			}
		})
	}
}

// `detector: auto` under an admitted-only profile never picks a refused
// detector, not even one with the best scorecard of its exact build: it
// picks the best admitted one, or, with none, stays auto. any mode picks
// the bring-your-own detector on that scorecard.
func TestAutoNeverPicksARefusedDetector(t *testing.T) {
	pi := []domain.DetectionID{"CG-PI-001"}
	p := domain.DefaultProfile()
	p.Detections["CG-PI-001"] = domain.DetectionRule{Enabled: true, Threshold: 0.5, Detector: domain.DetectorAuto}
	for _, byo := range []CoverageSource{
		{Name: "byo", Version: "1.0", IDs: pi, NotAdmitted: "listed in the plugin index as candidate, not reference"},
		{Name: "byo", Version: "1.0+byo.1a2b3c4d", IDs: pi},
	} {
		admitted := CoverageSource{Name: "admitted", Version: "2.0", IDs: pi}
		in := CoverageInput{Catalog: testCatalog(t), Profile: p, Targets: piTargets, Sources: []CoverageSource{byo, admitted},
			Scorecards: []domain.Scorecard{card("byo", byo.Version, "CG-PI-001", 0.99, 0.001, time.Millisecond),
				card("admitted", "2.0", "CG-PI-001", 0.80, 0.02, time.Millisecond)}}
		if got := SelectDetectors(in).Rule("CG-PI-001").Detector; got != "byo" {
			t.Fatalf("%s any mode: auto picks %q, want byo on its exact build's scorecard", byo.Version, got)
		}
		in.Profile.DetectorSource = domain.DetectorSourceAdmitted
		if got := SelectDetectors(in).Rule("CG-PI-001").Detector; got != "admitted" {
			t.Fatalf("%s admitted mode: auto picks %q, want the admitted detector", byo.Version, got)
		}
		in.Sources = []CoverageSource{byo}
		if got := SelectDetectors(in).Rule("CG-PI-001").Detector; got != domain.DetectorAuto {
			t.Fatalf("%s admitted mode, no admitted detector: auto picks %q", byo.Version, got)
		}
	}
}
