package console

import (
	"net/http"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// byoSnapshot has three detectors (ADR-0079): mine, a bring-your-own
// detector that answered, with a scorecard of its exact build that meets
// the target (its plugin also reports waf's id); waf, an admitted plugin
// that answered; and ref, an admitted plugin the console did not ask, so
// its build is not known. Beside them, fickling is a bring-your-own Scanner
// plugin, which spec.detectors.source does not cover. Two routes run the
// default profile (source as given) and the admitted-only profile strict.
func byoSnapshot(defaultSource string) Snapshot {
	in := app.CoverageInput{Sources: []app.CoverageSource{
		{Name: "mine", Version: "1.0", IDs: []domain.DetectionID{"CG-PI-001"}, NotAdmitted: "not in the plugin index"},
		{Name: "waf", Version: "2.0", IDs: []domain.DetectionID{"CG-SQL-001"}},
		{Name: "ref", Version: "0.5.0", IDs: []domain.DetectionID{"CG-CODE-001"}, Unverified: true},
		{Name: "fickling", Version: "0.1.3", Kind: "Scanner", IDs: []domain.DetectionID{"CG-SC-002"}, Unverified: true,
			NotAdmitted: "listed in the plugin index as candidate, not reference"},
	}}
	cards := []domain.Scorecard{
		{Detector: "mine", Version: "1.0", Suite: "ext", Detections: []domain.DetectionScore{covScore("CG-PI-001", 0.97)}},
		{Detector: "waf", Version: "2.0", Suite: "ext", Detections: []domain.DetectionScore{covScore("CG-SQL-001", 0.99)}},
		{Detector: "ref", Version: "0.5.0", Suite: "ext", Detections: []domain.DetectionScore{covScore("CG-CODE-001", 0.99)}},
	}
	profile := func(name, source string) *v1alpha1.SecurityProfile {
		p := &v1alpha1.SecurityProfile{ObjectMeta: metav1.ObjectMeta{Name: name}}
		if source != "" {
			p.Spec.Detectors = &v1alpha1.DetectorsSpec{Source: source}
		}
		return p
	}
	route := func(name, profile string) *v1alpha1.GatewayPolicy {
		return &v1alpha1.GatewayPolicy{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: v1alpha1.GatewayPolicySpec{Profile: profile, RequestsPerMinute: 1}}
	}
	plugin := func(name string, ids ...string) *v1alpha1.CiguaPlugin {
		return &v1alpha1.CiguaPlugin{ObjectMeta: metav1.ObjectMeta{Name: name}, Status: v1alpha1.CiguaPluginStatus{Ready: true, DetectionIDs: ids}}
	}
	return Snapshot{Mode: "local", Coverage: &in, Scorecards: cards,
		Profiles: []*v1alpha1.SecurityProfile{profile("default", defaultSource), profile("strict", string(domain.DetectorSourceAdmitted))},
		Routes:   []*v1alpha1.GatewayPolicy{route("open", "default"), route("locked", "strict")},
		Plugins:  []*v1alpha1.CiguaPlugin{plugin("mine", "CG-PI-001", "CG-SQL-001"), plugin("waf", "CG-SQL-001"), plugin("ref", "CG-CODE-001")}}
}

// cliRows is what `cigua coverage` computes for the same input under
// profile: app.ComputeCoverage with the profile itself.
func cliRows(t *testing.T, snap Snapshot, profile string) map[string]app.CoverageRow {
	t.Helper()
	p, err := findProfile(snap, profile).ToDomain()
	if err != nil {
		t.Fatal(err)
	}
	in := *snap.Coverage
	in.Catalog, in.Targets, in.Scorecards, in.Profile = catalog.Default(), qualityTargets, snap.Scorecards, p
	out := map[string]app.CoverageRow{}
	for _, r := range app.ComputeCoverage(in).Rows {
		out[string(r.ID)] = r
	}
	return out
}

// agree fails when a console row says otherwise than `cigua coverage`'s
// row for the same id: the status, the detector, its label and the reason.
func agree(t *testing.T, what string, row CoverageRow, c app.CoverageRow) {
	t.Helper()
	if row.Status != consoleStatus(c) || row.Refused != c.Refused || row.BringYourOwn != c.BringYourOwn || row.Reason != c.Reason ||
		c.Control == "" && row.Detector != versioned(c.Detector, c.Version) {
		t.Errorf("%s %s: console %q %q refused=%v byo=%q (%s), cigua coverage %q %q refused=%v byo=%q (%s)", what, row.ID,
			row.Status, row.Detector, row.Refused, row.BringYourOwn, row.Reason, c.Status, c.Detector, c.Refused, c.BringYourOwn, c.Reason)
	}
}

// The console rates the catalog with the default profile's
// spec.detectors.source, as `cigua coverage` rates that profile: under
// admitted, the bring-your-own detector and the plugin whose build the
// console cannot see are refused, and only the admitted plugin that
// answered rates its id; the bring-your-own scanner is labelled and still
// rates its id. Under any, the bring-your-own detector is rated on its own
// exact-build scorecard and labelled.
func TestCoverageAppliesTheDefaultProfilesDetectorSource(t *testing.T) {
	cat := catalog.Default()
	for _, source := range []string{"", string(domain.DetectorSourceAdmitted)} {
		snap := byoSnapshot(source)
		cli := cliRows(t, snap, "default")
		rows := map[string]CoverageRow{}
		for _, r := range BuildCoverage(cat, snap).Rows {
			rows[r.ID] = r
			if c, ok := cli[r.ID]; ok {
				agree(t, "source "+source, r, c)
			}
		}
		pi, sql := rows["CG-PI-001"], rows["CG-SQL-001"]
		if pi.BringYourOwn != "not in the plugin index" || sql.Status != StatusMeets || sql.BringYourOwn != "" {
			t.Errorf("source %q: CG-PI-001 %+v, CG-SQL-001 %+v", source, pi, sql)
		}
		if source == "" {
			if pi.Status != StatusMeets || pi.Refused || pi.Detector != "mine@1.0" {
				t.Errorf("any: the bring-your-own detector's exact build is measured: %+v", pi)
			}
			continue
		}
		if pi.Status != StatusUnmeasured || !pi.Refused || !strings.HasPrefix(pi.Reason, "refused: not admitted (not in the plugin index") {
			t.Errorf("admitted: CG-PI-001 is rated on a detector the guard sends no traffic: %+v", pi)
		}
		if code := rows["CG-CODE-001"]; !code.Refused || !strings.Contains(code.Reason, app.Undescribed) {
			t.Errorf("admitted: a plugin the console did not ask is refused, as cigua coverage without --probe refuses it: %+v", code)
		}
		if sc := rows["CG-SC-002"]; sc.Refused || sc.Detector != "fickling@0.1.3" || sc.BringYourOwn == "" || strings.Contains(sc.Reason, "refused") {
			t.Errorf("admitted: a bring-your-own scanner is labelled, never refused (the switch covers detectors): %+v", sc)
		}
		d, _ := BuildDetectorDetail(cat, nil, snap, "CG-PI-001")
		if why := strings.Join(d.Why, " "); !strings.Contains(why, "the default profile refuses mine@1.0") {
			t.Errorf("detection page: %q", why)
		}
		d, _ = BuildDetectorDetail(cat, nil, snap, "CG-CODE-001")
		if why := strings.Join(d.Why, " "); !strings.Contains(why, "--probe") {
			t.Errorf("detection page does not say what the console cannot know: %q", why)
		}
	}
}

// Each route is rated with its own profile's spec.detectors.source: on the
// admitted-only route the bring-your-own plugin serves nothing though it is
// ready, its id is refused, and the profile's risks name the id left with
// no admitted detector, as `cigua coverage --profile` and the review say.
func TestRouteAppliesItsProfilesDetectorSource(t *testing.T) {
	cat := catalog.Default()
	snap := byoSnapshot("")
	rows := func(d RouteDetail) map[string]RouteCoverage {
		out := map[string]RouteCoverage{}
		for _, r := range d.Rows {
			out[r.ID] = r
		}
		return out
	}
	open, _ := BuildRoute(cat, snap, "open")
	locked, ok := BuildRoute(cat, snap, "locked")
	if !ok {
		t.Fatal("no route locked")
	}
	for name, d := range map[string]RouteDetail{"default": open, "strict": locked} {
		cli := cliRows(t, snap, name)
		for _, r := range d.Rows {
			if c, ok := cli[r.ID]; ok {
				agree(t, "route on "+name, r.CoverageRow, c)
			}
		}
	}
	if r := rows(open)["CG-PI-001"]; r.ServedBy != "mine" || r.Status != StatusMeets || r.BringYourOwn == "" || r.Refused {
		t.Errorf("open route: %+v", r)
	}
	r := rows(locked)["CG-PI-001"]
	if r.ServedBy != "" || !r.Deployed || !r.Refused || r.Status != StatusUnmeasured {
		t.Errorf("locked route: CG-PI-001 is served by a refused plugin: %+v", r)
	}
	if r := rows(locked)["CG-SQL-001"]; r.ServedBy != "waf" || r.Status != StatusMeets {
		t.Errorf("locked route: only the admitted plugin serves CG-SQL-001: %+v", r)
	}
	if r := rows(open)["CG-SQL-001"]; r.ServedBy != "mine, waf" {
		t.Errorf("open route: every ready plugin that reports CG-SQL-001 serves it: %+v", r)
	}
	if locked.Counts[StatusMeets] != 1 || locked.Counts["not deployed"] != 0 {
		t.Errorf("locked route counts: %v", locked.Counts)
	}
	risks := strings.Join(riskMessages(locked.ProfileRisks), "; ")
	for _, id := range []string{"CG-PI-001", "CG-CODE-001"} {
		if !strings.Contains(risks, id+" has no admitted detector") {
			t.Errorf("locked route's profile risks lack %s: %s", id, risks)
		}
	}
	if strings.Contains(risks, "CG-SC-002") {
		t.Errorf("locked route's profile risks name the id only a scanner checks, which the switch does not refuse: %s", risks)
	}
	if risks := strings.Join(riskMessages(open.ProfileRisks), "; "); strings.Contains(risks, "admitted") {
		t.Errorf("open route's profile risks: %s", risks)
	}
}

// The pages label a bring-your-own detector with its reason, and a refused
// one as refused, as `cigua coverage` labels them.
func TestPagesLabelBringYourOwnAndRefusedDetectors(t *testing.T) {
	f := newFake()
	f.snap = byoSnapshot("")
	_, h := newServer(t, f, Auth{LocalToken: "tok"})
	for target, want := range map[string][]string{
		"/detectors?q=CG-PI-001": {"mine@1.0 <span class=\"muted\" title=\"not in the plugin index\">(bring your own<span class=\"sr\">: not in the plugin index</span>)</span>"},
		"/detectors/CG-PI-001":   {"run by mine@1.0", "(bring your own", "is bring your own (not in the plugin index)"},
		"/routes/locked":         {"<span class=\"st fail\">refused</span> mine@1.0", "CG-PI-001 has no admitted detector"},
		"/routes/open":           {"mine <span class=\"muted\" title=\"not in the plugin index\">(bring your own"},
	} {
		w := do(h, http.MethodGet, target, nil, cookie)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d", target, w.Code)
		}
		for _, s := range want {
			if !strings.Contains(w.Body.String(), s) {
				t.Errorf("%s lacks %q", target, s)
			}
		}
	}
}
