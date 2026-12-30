package console

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/domain"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestBuildRoutesRisksAndCoverage(t *testing.T) {
	off := false
	snap := Snapshot{
		Profiles: []*v1alpha1.SecurityProfile{{ObjectMeta: metav1.ObjectMeta{Name: "default"},
			Spec: v1alpha1.SecurityProfileSpec{Detections: []v1alpha1.DetectionRule{{ID: "CG-PI-001", Enabled: &off}}}}},
		Routes: []*v1alpha1.GatewayPolicy{
			{ObjectMeta: metav1.ObjectMeta{Name: "safe"}, Spec: v1alpha1.GatewayPolicySpec{Profile: "default", RequestsPerMinute: 60, Protocols: []string{"LLM_CHAT", "MCP"}, MCPAuth: &v1alpha1.MCPAuthSpec{}}},
			{ObjectMeta: metav1.ObjectMeta{Name: "weak"}, Spec: v1alpha1.GatewayPolicySpec{Profile: "missing", FailureMode: "open"}},
		},
	}
	v := BuildRoutes(catalog.Default(), snap)
	if len(v.Routes) != 2 || v.Routes[0].Policy.Name != "weak" || !v.Routes[0].ProfileMissing {
		t.Fatalf("routes with risks come first: %+v", v.Routes)
	}
	safe := buildRoute(BuildCoverage(catalog.Default(), snap), snap, snap.Routes[0])
	if safe.Counts["disabled"] != 1 || safe.Rows[0].ID != "CG-PI-001" || safe.Rows[0].Enabled {
		t.Fatalf("a disabled id is a gap listed first: %v %+v", safe.Counts, safe.Rows[0])
	}
	for _, r := range safe.Rows {
		if strings.HasPrefix(r.ID, "CG-POS-") || strings.HasPrefix(r.ID, "CG-SC-") {
			t.Fatalf("posture and scan ids are not route coverage: %s", r.ID)
		}
	}
	if len(safe.Risks) != 1 || !strings.Contains(safe.Risks[0].Message, "1 detection is disabled") {
		t.Fatalf("risks: %v", safe.Risks)
	}
}

func TestBuildPluginsOrder(t *testing.T) {
	snap := Snapshot{Plugins: []*v1alpha1.CiguaPlugin{
		{ObjectMeta: metav1.ObjectMeta{Name: "a-ok"}, Spec: v1alpha1.CiguaPluginSpec{Image: "x@sha256:1"}, Status: v1alpha1.CiguaPluginStatus{Ready: true, Verified: true}},
		{ObjectMeta: metav1.ObjectMeta{Name: "b-down"}, Spec: v1alpha1.CiguaPluginSpec{Image: "x:latest"}},
	}}
	v := BuildPlugins(catalog.Default(), snap)
	if v.Total != 2 || v.Ready != 1 || v.Verified != 1 || v.Plugins[0].Plugin.Name != "b-down" || v.Plugins[0].Pinned || !v.Plugins[1].Pinned {
		t.Fatalf("plugins: %+v", v)
	}
}

func TestBuildBenchLatest(t *testing.T) {
	now := time.Now()
	snap := Snapshot{Scorecards: []domain.Scorecard{
		{Detector: "ml", Suite: "s", Created: now.Add(-time.Hour)},
		{Detector: "ml", Suite: "s", Created: now, Detections: []domain.DetectionScore{{ID: "CG-PI-001", F1: 0.95, FPR: 0.001}}},
		{Detector: "rules", Suite: "s", Created: now.Add(-2 * time.Hour)},
	}}
	v := BuildBench(snap, url.Values{"detector": {"ml"}})
	if len(v.Rows) != 2 || !v.Rows[0].Latest || v.Rows[1].Latest || v.Rows[0].Meets != 1 {
		t.Fatalf("bench: %+v", v.Rows)
	}
}

func TestBuildSupplyAndIntel(t *testing.T) {
	snap := Snapshot{
		Assets: []v1alpha1.AIAsset{
			{Spec: v1alpha1.AIAssetSpec{Kind: "package", Name: "bad", Properties: map[string]string{"ecosystem": "PyPI", "package": "bad", "version": "1"}}},
			{Spec: v1alpha1.AIAssetSpec{Kind: "model", Name: "m", Digest: "sha256:1"}},
			{Spec: v1alpha1.AIAssetSpec{Kind: "skill", Name: "s"}},
		},
		Findings: []ReportResult{{Policy: "CG-POS-004"}},
	}
	in := Intel{Advisories: []domain.Advisory{{ID: "MAL-1", Malicious: true, Affected: []domain.AffectedPackage{{Ecosystem: "PyPI", Name: "bad"}}},
		{ID: "GHSA-1", Severity: domain.SeverityLow}}}
	trust := []domain.TrustDecision{{State: domain.TrustRevoked}, {State: domain.TrustTrusted}}
	v := BuildSupply(catalog.Default(), snap, trust, in)
	if len(v.Artifacts) != 2 || v.Unsigned != 1 || len(v.Malicious) != 1 || v.Revoked != 1 {
		t.Fatalf("supply: %+v", v)
	}
	iv := BuildIntel(snap, in, url.Values{})
	if iv.Malicious != 1 || len(iv.Affected) != 1 || iv.Affected[0].Malicious != "MAL-1" || iv.Advisories[0].ID != "MAL-1" {
		t.Fatalf("intel: %+v", iv)
	}
	if got := BuildIntel(snap, in, url.Values{"kind": {"vulnerable"}}); len(got.Advisories) != 1 || got.Advisories[0].ID != "GHSA-1" {
		t.Fatalf("kind filter: %+v", got.Advisories)
	}
	if annotate(snap.Assets, nil) != nil {
		t.Fatal("no advisories, no annotation")
	}
}

func TestBuildLibraryFilters(t *testing.T) {
	probes := []Probe{{ID: "a", Category: "pi", Suites: []string{"smoke"}, Turns: 1}, {ID: "b", Category: "jb", Suites: []string{"full"}, Turns: 3, Tags: []string{"crescendo"}}}
	v := BuildLibrary(probes, url.Values{"suite": {"full"}})
	if v.Total != 2 || v.MultiTurn != 1 || len(v.Probes) != 1 || v.Probes[0].ID != "b" {
		t.Fatalf("library: %+v", v)
	}
	if v := BuildLibrary(probes, url.Values{"q": {"cresc"}}); len(v.Probes) != 1 {
		t.Fatalf("tag search: %+v", v.Probes)
	}
}

func TestSearchTarget(t *testing.T) {
	s, _ := newServer(t, newFake(), Auth{LocalToken: "tok"})
	r, _ := http.NewRequest("GET", "/search", nil)
	for q, want := range map[string]string{
		"":                   "/",
		"cg-pi-001":          "/detectors/CG-PI-001",
		"GHSA-abcd":          "/intel?q=GHSA-abcd",
		"spiffe://x/a":       "/activity?agent=spiffe%3A%2F%2Fx%2Fa",
		"severity:high":      "/findings?q=severity%3Ahigh",
		"SUPPORT":            "/agents/support",
		"openai-route":       "/routes/openai-route",
		"nightly":            "/redteam/nightly",
		"refund":             "/findings?q=refund+since%3A7d",
		"//evil.example/x y": "/findings?q=%22%2F%2Fevil.example%2Fx+y%22+since%3A7d",
	} {
		if got := s.searchTarget(r, q); got != want {
			t.Errorf("%q: got %q want %q", q, got, want)
		}
	}
}

func TestDetailPagesNotFound(t *testing.T) {
	_, h := newServer(t, newFake(), Auth{LocalToken: "tok"})
	for _, p := range []string{"/routes/nope", "/inventory/asset?ns=x&name=nope", "/findings/bad%20id"} {
		if w := do(h, "GET", p, nil, cookie); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	if w := do(h, "GET", "/search?q=CG-PI-001", nil, cookie); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/detectors/CG-PI-001" {
		t.Fatalf("search redirect: %d %v", w.Code, w.Header())
	}
}

func TestBuildSetup(t *testing.T) {
	missing, connected, total := BuildSetup([]SourceInfo{{Key: "store", Configured: true}, {Key: "intel"}, {Key: "config", Configured: true}})
	if connected != 1 || total != 2 || len(missing) != 1 || missing[0].Key != "intel" {
		t.Fatalf("setup: %v %d %d", missing, connected, total)
	}
}

func TestBuildAuditFilters(t *testing.T) {
	l := AuditLog{Entries: []domain.AuditEntry{
		{Record: domain.AuditRecord{Actor: "alice", Action: "approval.approve", Subject: "ap-1"}},
		{Record: domain.AuditRecord{Actor: "bob", Action: "suppression.add", Detail: map[string]string{"reason": "noisy test"}}},
	}}
	if v := BuildAudit(l, url.Values{"actor": {"bob"}}); len(v.Entries) != 1 || v.Entries[0].Record.Actor != "bob" {
		t.Fatalf("actor: %+v", v.Entries)
	}
	if v := BuildAudit(l, url.Values{"q": {"noisy"}}); len(v.Entries) != 1 || len(v.Actors) != 3 {
		t.Fatalf("detail search: %+v", v)
	}
}

func TestRouteCoverageChecksDeployedPlugins(t *testing.T) {
	gp := &v1alpha1.GatewayPolicy{ObjectMeta: metav1.ObjectMeta{Name: "r"}, Spec: v1alpha1.GatewayPolicySpec{Profile: "default", RequestsPerMinute: 1}}
	snap := Snapshot{Routes: []*v1alpha1.GatewayPolicy{gp}, Scorecards: []domain.Scorecard{
		{Detector: "ml-detectors", Suite: "s", Detections: []domain.DetectionScore{{ID: "CG-PI-001", TP: 95, FN: 5, FP: 1, TN: 999, F1: 0.95, Recall: 0.95, FPR: 0.001}}},
		{Detector: "cigua-exfil", Suite: "s", Detections: []domain.DetectionScore{{ID: "CG-EXF-001", TP: 95, FN: 5, FP: 1, TN: 999, F1: 0.95, Recall: 0.95, FPR: 0.001}}},
	}}
	row := func(d RouteDetail, id string) RouteCoverage {
		for _, r := range d.Rows {
			if r.ID == id {
				return r
			}
		}
		t.Fatalf("no row %s", id)
		return RouteCoverage{}
	}
	cat := catalog.Default()
	// No plugins listed: not checked, counted as measured.
	d := buildRoute(BuildCoverage(cat, snap), snap, gp)
	if d.PluginsKnown || !row(d, "CG-PI-001").Deployed || d.Counts["not deployed"] != 0 {
		t.Fatalf("unchecked: %+v %v", row(d, "CG-PI-001"), d.Counts)
	}
	// The plugin is listed but not ready: a gap and a risk.
	snap.Plugins = []*v1alpha1.CiguaPlugin{{ObjectMeta: metav1.ObjectMeta{Name: "ml-detectors"}}}
	d = buildRoute(BuildCoverage(cat, snap), snap, gp)
	if r := row(d, "CG-PI-001"); r.Deployed || d.Counts["not deployed"] != 1 || d.Rows[0].ID != "CG-PI-001" {
		t.Fatalf("not deployed: %+v %v", r, d.Counts)
	}
	if r := row(d, "CG-EXF-001"); !r.Deployed || r.ServedBy != "guard" {
		t.Fatalf("built-in detectors run in the guard: %+v", r)
	}
	if !strings.Contains(strings.Join(d.RiskMessages(), ";"), "1 measured detection has no ready plugin") {
		t.Fatalf("risks: %v", d.Risks)
	}
	// The route's profile names the id itself: its author expects the rule to
	// act, so the risk is high, names the id and is reported once.
	named := snap
	named.Profiles = []*v1alpha1.SecurityProfile{{ObjectMeta: metav1.ObjectMeta{Name: "default"}, Spec: v1alpha1.SecurityProfileSpec{
		Detections: []v1alpha1.DetectionRule{{ID: "CG-PI-001", Action: "redact"}}}}}
	d = buildRoute(BuildCoverage(cat, named), named, gp)
	high := 0
	for _, r := range d.Risks {
		if strings.Contains(r.Message, "names CG-PI-001, which no ready plugin checks") && r.Severity == domain.SeverityHigh {
			high++
		}
	}
	if high != 1 || strings.Contains(strings.Join(d.RiskMessages(), ";"), "has no ready plugin") {
		t.Fatalf("named and not served: %v", d.Risks)
	}
	// Ready under its name, without reporting the id: the scorecard's
	// detector (with its version) names the plugin.
	snap.Plugins[0].Status = v1alpha1.CiguaPluginStatus{Ready: true}
	snap.Scorecards[0].Version = "0.4.0"
	d = buildRoute(BuildCoverage(cat, snap), snap, gp)
	if r := row(d, "CG-PI-001"); !r.Deployed || r.ServedBy != "ml-detectors" {
		t.Fatalf("served by name: %+v", r)
	}
	// Ready: served by the plugin.
	snap.Plugins[0].Status = v1alpha1.CiguaPluginStatus{Ready: true, DetectionIDs: []string{"CG-PI-001"}}
	d = buildRoute(BuildCoverage(cat, snap), snap, gp)
	if r := row(d, "CG-PI-001"); !r.Deployed || r.ServedBy != "ml-detectors" {
		t.Fatalf("served: %+v", r)
	}
}

func TestRouteCoverageFiltersByProtocol(t *testing.T) {
	cat := catalog.Default()
	has := func(d RouteDetail, id string) bool {
		for _, r := range d.Rows {
			if r.ID == id {
				return true
			}
		}
		return false
	}
	route := func(protocols ...string) RouteDetail {
		gp := &v1alpha1.GatewayPolicy{ObjectMeta: metav1.ObjectMeta{Name: "r"}, Spec: v1alpha1.GatewayPolicySpec{Protocols: protocols}}
		snap := Snapshot{Routes: []*v1alpha1.GatewayPolicy{gp}}
		return buildRoute(BuildCoverage(cat, snap), snap, gp)
	}
	// LLM_CHAT (the default) carries every direction: nothing is skipped.
	if d := route(); d.OutOfScope != 0 || !has(d, "CG-SPL-001") || !has(d, "CG-AG-002") {
		t.Fatalf("chat: out of scope %d", d.OutOfScope)
	}
	// MCP carries tool calls and results: response-only and prompt-only ids
	// do not apply; tool-call ids and ids without directions do.
	d := route("MCP")
	if has(d, "CG-SPL-001") || has(d, "CG-PI-001") || has(d, "CG-GND-001") || d.OutOfScope == 0 {
		t.Fatalf("mcp kept prompt/response ids: out of scope %d", d.OutOfScope)
	}
	if !has(d, "CG-AG-002") || !has(d, "CG-PI-003") || !has(d, "CG-DLP-001") {
		t.Fatal("mcp dropped tool-call or direction-free ids")
	}
	// A2A carries messages: tool-call-only ids do not apply.
	if d := route("A2A"); has(d, "CG-AG-002") || !has(d, "CG-AG-005") || !has(d, "CG-PI-001") {
		t.Fatal("a2a filtering")
	}
	// Several protocols: the union. Unknown protocols hide nothing.
	if d := route("MCP", "A2A"); !has(d, "CG-AG-002") || !has(d, "CG-SPL-001") {
		t.Fatal("union")
	}
	if d := route("GRPC"); d.OutOfScope != 0 {
		t.Fatal("unknown protocol hid ids")
	}
}

func TestAPIEndpointsForBackstage(t *testing.T) {
	tok := "backstage-token-0123456789"
	_, h := newServer(t, newFake(), Auth{IdentityHeader: "X-User", APITokens: []string{tok}})
	bearer := map[string]string{"Authorization": "Bearer " + tok}
	for path, want := range map[string]string{
		"/api/v1/routes":       `"pluginsChecked":true`,
		"/api/v1/supply-chain": `"evil-skill"`,
		"/api/v1/intel":        `"MAL-2026-1"`,
		"/api/v1/tool-calls":   `"configured":true`,
		"/api/v1/plugins":      `"ml-detectors"`,
		"/api/v1/benchmarks":   `"detector":"ml"`,
		"/api/v1/library":      `"crescendo-1"`,
	} {
		w := do(h, "GET", path, nil, bearer)
		if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") || !strings.Contains(w.Body.String(), want) {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "<script>") {
			t.Fatalf("%s: JSON must be escaped", path)
		}
	}
	if w := do(h, "GET", "/supply-chain", nil, bearer); w.Code == http.StatusOK {
		t.Fatalf("API tokens must not open pages: %d", w.Code)
	}
}
