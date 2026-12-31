package console

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ayege/cigua/adapters/present/oscal"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/domain"
)

const xss = "<script>alert(1)</script>"

type fakeData struct {
	decideErr error
	searchErr error
	snap      Snapshot
	needs     []Need
	approvals []domain.Approval
	decided   []string
	searches  []Search
	noStore   bool
	records   Records
	recErr    error
}

func (f *fakeData) Records(context.Context, string) (Records, error) {
	if f.noStore {
		return Records{}, ErrNotConfigured
	}
	return f.records, f.recErr
}

func (f *fakeData) Snapshot(_ context.Context, n Need) Snapshot {
	f.needs = append(f.needs, n)
	return f.snap
}
func (f *fakeData) Approvals(context.Context) ([]domain.Approval, error) { return f.approvals, nil }
func (f *fakeData) Decide(_ context.Context, id string, approve bool, user, reason string) (domain.Approval, error) {
	f.decided = append(f.decided, id+"|"+map[bool]string{true: "approve", false: "deny"}[approve]+"|"+user+"|"+reason)
	return domain.Approval{ID: id}, f.decideErr
}
func (f *fakeData) Quarantines(context.Context) ([]domain.Quarantine, error) {
	return []domain.Quarantine{{Agent: "spiffe://x/a", Reason: xss, By: "alice", Since: time.Now().Add(-time.Hour), Source: "api"}}, nil
}
func (f *fakeData) Grants(context.Context) ([]Grant, error) {
	return []Grant{{Agent: "spiffe://x/a", Tools: []string{"billing/refund"}, GrantedBy: "bob", ExpiresAt: time.Now().Add(time.Hour)},
		{Agent: "spiffe://x/a", Tools: []string{"old/expired"}, ExpiresAt: time.Now().Add(-time.Hour)}}, nil
}
func (f *fakeData) Search(_ context.Context, s Search) (Table, error) {
	f.searches = append(f.searches, s)
	if f.noStore {
		return Table{}, ErrNotConfigured
	}
	if f.searchErr != nil {
		return Table{}, f.searchErr
	}
	return Table{Header: []string{"time", "severity", "detection", "agent", "action"},
		Rows: [][]string{{"2026-12-02 10:00:00Z", "high", "CG-PI-001", "spiffe://x/a", "block"}, {"2026-12-02 09:00:00Z", "low", xss, "", "flag"}}}, nil
}
func (f *fakeData) Facets(context.Context, Search, []string) (map[string][]domain.FacetCount, error) {
	return map[string][]domain.FacetCount{"severity": {{Value: "high", Count: 3}}, "agent": {{Value: "spiffe://x/a b", Count: 1}}}, nil
}
func (f *fakeData) Export(_ context.Context, s Search) ([]byte, string, error) {
	f.searches = append(f.searches, s)
	return []byte("time,severity\n"), "text/csv", nil
}
func (f *fakeData) Activity(_ context.Context, agent, session, since string) ([]ActivityItem, error) {
	return []ActivityItem{
		{Type: "decision", Time: time.Now(), Kind: "tool_call", Action: "block", Control: "flow", Server: "mail", Tool: "send", Flags: []string{"tainted:to"}, Reasons: []string{xss}},
		{Type: "finding", Time: time.Now(), Detection: "CG-PI-001", Severity: "high", Action: "block", Message: "injection"},
	}, nil
}
func (f *fakeData) Compliance(context.Context) ([]ComplianceReport, error) {
	return []ComplianceReport{{Dir: "evidence/eu", Signed: true, Summary: oscal.Summary{Title: "Cigua evidence report: EU AI Act", Framework: "eu-ai-act",
		Generated: time.Now(), Disclaimer: domain.ComplianceDisclaimer, Counts: map[string]int{"gap": 1},
		Controls: []oscal.SummaryControl{{ID: "eu-ai-act-art-15", Title: "Art. 15 Accuracy", Status: "gap", Detail: "Gaps: " + xss}}}}}, nil
}
func (f *fakeData) Audit(context.Context, int) (AuditLog, error) {
	return AuditLog{Location: "audit/", Total: 3, Covered: 2, Checkpoints: 1, KeysConfigured: true,
		Entries: []domain.AuditEntry{{Seq: 3, Hash: strings.Repeat("a", 64), Record: domain.AuditRecord{Time: time.Now(), Actor: "alice", Action: "approval.approve", Subject: xss}}}}, nil
}

func (f *fakeData) Alerts(context.Context) ([]AlertRule, error) {
	if f.noStore {
		return nil, ErrNotConfigured
	}
	return []AlertRule{
		{Name: "quiet-rule", View: "high-severity-24h", Threshold: 3, Window: "1h0m0s", LastFired: time.Now().Add(-3 * time.Hour)},
		{Name: xss, View: "high-severity-24h", Query: "agent:x", Threshold: 1, Window: "10m0s", Severity: "high", Channels: []string{"slack"}, LastFired: time.Now().Add(-time.Minute)},
	}, nil
}
func (f *fakeData) Suppressions(context.Context) ([]Suppression, error) {
	if f.noStore {
		return nil, ErrNotConfigured
	}
	return []Suppression{
		{Suppression: domain.Suppression{ID: "sup-1", Collection: "findings", Query: "agent:spiffe://x/test", Reason: xss, By: "amy", Expires: time.Now().Add(2 * time.Minute)}, Active: true},
		{Suppression: domain.Suppression{ID: "sup-0", Collection: "decisions", Query: "kind:plan", Reason: "old", By: "bob", Expires: time.Now().Add(-time.Hour)}},
	}, nil
}
func (f *fakeData) Trust(context.Context) ([]domain.TrustDecision, error) {
	return []domain.TrustDecision{{Digest: "sha256:aaaa", Name: "pdf-skill", State: domain.TrustTrusted, Actor: "amy"},
		{Digest: "sha256:bbbb", Name: "evil-skill", State: domain.TrustRevoked, Reason: xss, Actor: "bob"}}, nil
}
func (f *fakeData) Intel(context.Context) (Intel, error) {
	return Intel{Location: "intel/", Updated: time.Now().Add(-time.Hour), Advisories: []domain.Advisory{
		{ID: "MAL-2026-1", Summary: "Malicious code in leftpad-ai", Malicious: true, Affected: []domain.AffectedPackage{{Ecosystem: "PyPI", Name: "leftpad-ai"}}},
		{ID: "GHSA-xxxx-yyyy-zzzz", Summary: xss, Severity: domain.SeverityHigh, Affected: []domain.AffectedPackage{{Ecosystem: "PyPI", Name: "langchain", Versions: []string{"0.1.0"}}}},
	}}, nil
}
func (f *fakeData) Sources() []SourceInfo {
	return []SourceInfo{{Key: "config", Configured: true, Location: "examples/guard/config", Detail: "local mode"},
		{Key: "store", Configured: !f.noStore, Location: "http://store", Detail: "key set"}, {Key: "metrics"}}
}

func newFake() *fakeData {
	risk, passed, baseline := 64, false, 40
	return &fakeData{
		snap: Snapshot{Mode: "local", Taken: time.Now(),
			AgentPolicies: []*v1alpha1.AgentPolicy{{ObjectMeta: metav1.ObjectMeta{Name: "support"}, Spec: v1alpha1.AgentPolicySpec{Agents: []string{"spiffe://x/a"}}}},
			Assets: []v1alpha1.AIAsset{
				{Spec: v1alpha1.AIAssetSpec{Kind: "model", Name: xss, Location: "ns/x",
					Register: &v1alpha1.AIRegister{Owner: "ml-team", RiskTier: "high", Approval: &v1alpha1.AIApproval{ApprovedBy: "cto", Expires: "2020-01-01"}}}},
				{Spec: v1alpha1.AIAssetSpec{Kind: "agent", Name: "rogue-agent", Location: "spiffe://x/rogue"}},
				{ObjectMeta: metav1.ObjectMeta{Namespace: "ml"}, Spec: v1alpha1.AIAssetSpec{Kind: "package", Name: "leftpad-ai", Location: "requirements.txt",
					Properties: map[string]string{"ecosystem": "PyPI", "package": "leftpad-ai", "version": "1.0.0"}}},
				{ObjectMeta: metav1.ObjectMeta{Namespace: "ml"}, Spec: v1alpha1.AIAssetSpec{Kind: "mcp_server", Name: "files-mcp", Location: "npx files-mcp"}},
			},
			Routes: []*v1alpha1.GatewayPolicy{{ObjectMeta: metav1.ObjectMeta{Name: "openai-route"}, Spec: v1alpha1.GatewayPolicySpec{TargetRef: "openai", Profile: "strict",
				FailureMode: "open", Protocols: []string{"MCP"}}}},
			ScanPolicies: []*v1alpha1.ScanPolicy{{ObjectMeta: metav1.ObjectMeta{Name: "models-signed"}, Spec: v1alpha1.ScanPolicySpec{ImageReferences: []string{"ghcr.io/acme/*"}, RequireSignature: true}}},
			Plugins: []*v1alpha1.CiguaPlugin{{ObjectMeta: metav1.ObjectMeta{Name: "ml-detectors"}, Spec: v1alpha1.CiguaPluginSpec{Kind: "detector", Image: "ghcr.io/acme/ml:1"},
				Status: v1alpha1.CiguaPluginStatus{Ready: true, DetectionIDs: []string{"CG-PI-001", "CG-TOX-001"}}}},
			Campaigns: []*v1alpha1.RedTeamCampaign{{ObjectMeta: metav1.ObjectMeta{Name: "nightly"}, Spec: v1alpha1.RedTeamCampaignSpec{Target: "http://t", Baseline: &baseline},
				Status: v1alpha1.RedTeamCampaignStatus{LastRun: &metav1.Time{Time: time.Now().Add(-time.Hour)}, RiskScore: &risk, Passed: &passed, Attempted: 10, Succeeded: 4}},
				{ObjectMeta: metav1.ObjectMeta{Name: "adapter"}, Spec: v1alpha1.RedTeamCampaignSpec{TargetPlugin: "pyrit-target"},
					Status: v1alpha1.RedTeamCampaignStatus{LastRun: &metav1.Time{Time: time.Now().Add(-2 * time.Hour)}, Attempted: 7, Errored: 2, LibraryVersion: "lib-9"}}},
			Findings: []ReportResult{{Policy: "CG-POS-004", Rule: "privileged pod", Result: "fail", Severity: "high", Resource: "Deployment/vllm", Message: "privileged", Remediation: "drop privileges"}},
			Scorecards: []domain.Scorecard{{Detector: "ml", Version: "1", Suite: "seed", Detections: []domain.DetectionScore{
				{ID: "CG-PI-001", TP: 95, FN: 5, FP: 1, TN: 199, F1: 0.95, Recall: 0.95, FPR: 0.005},
				{ID: "CG-TOX-001", TP: 60, FN: 40, FP: 2, TN: 98, F1: 0.7, Recall: 0.6, FPR: 0.02}}}},
			Metrics: &Metrics{Window: "24h", Verdicts: map[string]float64{"allow": 90, "block": 10}, TopDetections: []Count{{Label: "CG-TOX-001", Value: 7}},
				Hourly: []Bucket{{Start: time.Now().Add(-2 * time.Hour), Total: 40, Blocked: 4}, {Start: time.Now().Add(-time.Hour), Total: 60, Blocked: 6}}},
		},
		approvals: []domain.Approval{
			{ID: "ap-1", Status: domain.ApprovalPending, Agent: "spiffe://x/a", Server: "billing", Tool: "refund",
				Arguments: map[string]any{"amount": 480, "note": xss}, Created: time.Now(), ExpiresAt: time.Now().Add(time.Hour)},
			{ID: "ap-0", Status: domain.ApprovalUsed, Agent: "spiffe://x/a", Server: "billing", Tool: "refund", Approver: "console",
				Reason: "[console:alice] ok", Created: time.Now().Add(-2 * time.Hour), Decided: time.Now().Add(-time.Hour)},
		},
	}
}

func newServer(t *testing.T, d Data, a Auth) (*Server, http.Handler) {
	t.Helper()
	ctl := catalog.DefaultControls()
	var controls []domain.Control
	for _, f := range ctl.Frameworks {
		controls = append(controls, ctl.For(f.ID)...)
	}
	s, err := New(&Server{Data: d, Catalog: catalog.Default(), Controls: controls, Views: catalog.Views(), Auth: a, Version: "test",
		Probes: []Probe{{ID: "pi-direct-1", Detection: "CG-PI-001", Category: "prompt_injection", Source: "builtin", Suites: []string{"smoke"}, Turns: 1},
			{ID: "crescendo-1", Detection: "CG-JB-002", Category: "jailbreak", Source: "builtin", Suites: []string{"full"}, Turns: 4, Tags: []string{"multi-turn"}}}})
	if err != nil {
		t.Fatal(err)
	}
	return s, s.Handler()
}

func do(h http.Handler, method, target string, form url.Values, hdr map[string]string) *httptest.ResponseRecorder {
	body := strings.NewReader("")
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, target, body)
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

var cookie = map[string]string{"Cookie": cookieName + "=tok"}

// pinCoverage is the catalog the pages are tested against, counted from the
// catalog so that a new detection id does not break the page tests.
var pinCoverage = BuildCoverage(catalog.Default(), newFake().snap)

// pageTotal and pageUnmeasured are the numbers the Overview and the detectors
// table print for the test snapshot.
var (
	pageTotal      = len(pinCoverage.Rows)
	pageUnmeasured = pinCoverage.Counts[StatusUnmeasured]
)

// pages are every GET page with content each must show.
var pages = map[string][]string{
	"/": {fmt.Sprintf("of %d", pageTotal), "10% blocked", "Verdicts per hour", "Needs attention", "1 tool call waits for a human decision", "CG-POS-010",
		"Riskiest assets", "vllm", "Malicious package", "Most frequent detections", "detection%3ACG-TOX-001", fmt.Sprintf("%d not measured", pageUnmeasured), "Finish setup", `class="btn btn-sm btn-primary"`},
	"/approvals":                         {"Review and approve</button>", "sha256:", "Recent decisions", `>alice <span class="muted">via console</span></span>`, `title="ok">ok</span>`, "Exact arguments", "All waiting", "Why was this held?"},
	"/alerts":                            {"1 rule is firing. 1 mute hides findings from alerts.", `aria-current="page">Firing <span class="tab-n">1</span>`, "slack", "Can fire again", "1 or more in 10m"},
	"/alerts?tab=rules":                  {"quiet-rule", ">Quiet</span>", ">Firing</span>", "Last fired", "No channel"},
	"/alerts?tab=muted":                  {"agent:spiffe://x/test", "amy", ">Soon</span>", "1 expired mute", "open=mute%3Asup-1"},
	"/alerts?open=mute:sup-1":            {"cigua suppressions remove", "sup-1", "Open what it hides", "End it now"},
	"/alerts?open=rule:quiet-rule":       {"Open the records it counts", "3 or more in 1h", "view=high-severity-24h"},
	"/sources":                           {"Findings store", "connected", "not connected", "--prometheus URL", "http://store", `href="/detectors">Coverage</a>`},
	"/findings":                          {"CG-PI-001", "Download", "high-severity-24h", "severity%3Ahigh"},
	"/incidents":                         {"No incident in the last 24h", "cigua correlate"},
	"/activity":                          {"Changes by people", "2 events", "Newest first, times in UTC", "Decision"},
	"/activity?agent=spiffe:%2F%2Fx%2Fa": {"<bdi>Called </bdi><b><bdi>send</bdi></b><bdi> on mail</bdi>", "tainted:to", "CG-PI-001", ">Today<", "Stop this agent"},
	"/quarantines":                       {"spiffe://x/a", "billing/refund", "cigua agent release"},
	"/agents":                            {"support", "rogue-agent", "1 inventoried agent has no agent policy"},
	"/agents/support":                    {`aria-label="Breadcrumb"`, "<h1>support</h1>", "Require approval", "quarantined", "billing/refund", "Timeline of"},
	"/inventory":                         {"With a problem", `aria-current="page">Assets <span class="tab-n">4</span>`, "Not registered", "review overdue", "rogue-agent"},
	"/inventory?tab=register":            {`<caption class="sr">AI system register</caption>`, "expired", "data categories"},
	"/inventory?tab=posture":             {"drop privileges", "privileged pod"},
	"/inventory?result=fail":             {`aria-current="page">Posture checks`, "drop privileges"},
	"/redteam":                           {"nightly", "+24", "40%"},
	"/redteam/nightly":                   {"Baseline", "4<span>/10", "Conditions"},
	"/redteam/adapter":                   {"<code>plugin pyrit-target</code>", "2 probes errored", "lib-9"},
	"/redteam?q=pyrit":                   {"adapter", "<code>plugin pyrit-target</code>", "2 probes errored"},
	"/detectors":                         {"Meets target", "CG-TOX-001", fmt.Sprintf("1–25 of %d", pageTotal), `class="sortable"`},
	"/detectors?status=below+target&sort=f1&dir=desc": {`aria-sort="descending"`, `Status: <b>below target</b>`, "Clear all"},
	"/detectors/CG-PI-001":                            {"Measurements", "95%", "Compliance controls it gives evidence for", "<h1>CG-PI-001</h1>", `href="/detectors"`},
	"/compliance":                                     {"eu-ai-act", "not a certification", "cigua compliance verify"},
	"/audit":                                          {"verified", "approval.approve", "Not yet signed"},
	"/audit?actor=nobody":                             {"No entry matches"},
	"/tool-calls":                                     {"Tool calls"},
	"/routes":                                         {"openai-route", "fails open", "MCP without OAuth", "profile strict is not loaded"},
	"/routes/openai-route":                            {"<h1>openai-route</h1>", "CG-PI-003", `href="/routes"`},
	"/supply-chain":                                   {"models-signed", "evil-skill", "leftpad-ai", "files-mcp", "MAL-2026-1"},
	"/intel":                                          {"MAL-2026-1", "GHSA-xxxx-yyyy-zzzz", "leftpad-ai", "malicious"},
	"/intel?kind=malicious":                           {"MAL-2026-1"},
	"/plugins":                                        {"ml-detectors", "not pinned", "unverified", "1 of 2 meet target"},
	"/benchmarks":                                     {"seed", "latest", "1 of 2"},
	"/redteam/library":                                {"pi-direct-1", "crescendo-1", "Multi-turn", "prompt_injection"},
	"/redteam/library?category=jailbreak":             {"crescendo-1"},
	"/inventory/asset?ns=ml&name=leftpad-ai":          {"<h1>leftpad-ai</h1>", "Malicious package", "MAL-2026-1", `href="/inventory"`},
	"/findings/abc-123":                               {"Finding abc-123", "CG-PI-001", `href="/findings"`},
	"/decisions/abc-123":                              {"Decision abc-123", `href="/activity"`},
}

func TestLocalTokenFlowAndPages(t *testing.T) {
	_, h := newServer(t, newFake(), Auth{LocalToken: "tok"})
	if w := do(h, "GET", "/", nil, nil); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "cigua ui") {
		t.Fatalf("no token: %d", w.Code)
	}
	if w := do(h, "GET", "/?token=wrong", nil, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", w.Code)
	}
	w := do(h, "GET", "/approvals?token=tok", nil, nil)
	if w.Code != http.StatusSeeOther || strings.Contains(w.Header().Get("Location"), "tok") || !strings.Contains(w.Header().Get("Set-Cookie"), "HttpOnly") {
		t.Fatalf("token exchange: %d %v", w.Code, w.Header())
	}
	for _, target := range []string{"//evil.example/x?token=tok", "/agents?token=tok&x=1", "/audit?token=tok"} {
		if loc := do(h, "GET", target, nil, nil).Header().Get("Location"); !strings.HasPrefix(loc, "/") || strings.HasPrefix(loc, "//") {
			t.Fatalf("%s: redirect must stay on site: %q", target, loc)
		}
	}
	for p, wants := range pages {
		w := do(h, "GET", p, nil, cookie)
		if w.Code != 200 {
			t.Fatalf("%s: %d\n%s", p, w.Code, w.Body.String())
		}
		if !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") || w.Header().Get("X-Frame-Options") != "DENY" {
			t.Fatalf("%s: security headers missing", p)
		}
		b := w.Body.String()
		if strings.Contains(b, xss) {
			t.Fatalf("%s: content must be HTML-escaped", p)
		}
		if strings.Contains(b, "style=") || strings.Contains(b, "<script") {
			t.Fatalf("%s: no inline styles or scripts (CSP)", p)
		}
		if !strings.Contains(b, `aria-current="page"`) || !strings.Contains(b, `href="#main"`) {
			t.Fatalf("%s: nav must mark the current page and offer a skip link", p)
		}
		for _, want := range wants {
			if !strings.Contains(b, want) {
				t.Errorf("%s: missing %q", p, want)
			}
		}
	}
	if w := do(h, "GET", "/static/console.css", nil, nil); w.Code != 200 {
		t.Fatalf("static: %d", w.Code)
	}
	// A page asks for the files at their versioned address, which the browser
	// keeps; every other answer is not stored.
	page := do(h, "GET", "/approvals", nil, cookie)
	if want := `href="/static/` + staticVersion + `/console.css"`; !strings.Contains(page.Body.String(), want) {
		t.Errorf("the page lacks %s", want)
	}
	for path, want := range map[string]struct {
		code  int
		cache string
	}{
		"/static/" + staticVersion + "/console.css":      {200, "public, max-age=31536000, immutable"},
		"/static/" + staticVersion + "/icons/search.svg": {200, "public, max-age=31536000, immutable"},
		"/static/" + staticVersion + "/none.css":         {404, ""},
		"/static/" + staticVersion + "/icons/":           {200, "no-store"},
		"/static/console.css":                            {200, "no-store"},
		"/approvals":                                     {200, "no-store"},
	} {
		w := do(h, "GET", path, nil, cookie)
		if got := w.Header().Get("Cache-Control"); w.Code != want.code || got != want.cache {
			t.Errorf("%s: %d %q, want %d %q", path, w.Code, got, want.code, want.cache)
		}
	}
	// The one embedded font (ADR-0092): the policy allows fonts from the
	// console only, and the file is served with its type because responses
	// carry nosniff.
	fw := do(h, "GET", "/static/fonts/PlusJakartaSans.woff2", nil, nil)
	if fw.Code != 200 || fw.Header().Get("Content-Type") != "font/woff2" {
		t.Fatalf("font: %d %q", fw.Code, fw.Header().Get("Content-Type"))
	}
	if csp := fw.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "font-src 'self'") || strings.Contains(csp, "data:") || strings.Contains(csp, "http") {
		t.Fatalf("font-src must be 'self' only: %q", csp)
	}
}

func TestPagesReadOnlyTheSourcesTheyShow(t *testing.T) {
	d := newFake()
	_, h := newServer(t, d, Auth{LocalToken: "tok"})
	for p, want := range map[string]Need{"/approvals": NeedConfig, "/findings": 0, "/inventory": NeedInventory, "/detectors": NeedConfig | NeedScorecards, "/": NeedAll} {
		d.needs = nil
		do(h, "GET", p, nil, cookie)
		if len(d.needs) != 1 || d.needs[0] != want {
			t.Fatalf("%s: needs %v, want %v", p, d.needs, want)
		}
	}
}

func TestErrorPages(t *testing.T) {
	_, h := newServer(t, newFake(), Auth{LocalToken: "tok"})
	for target, code := range map[string]int{"/nope": 404, "/agents/missing": 404, "/detectors/CG-NOPE-1": 404, "/redteam/missing": 404,
		"/findings/export?collection=decisions&format=sarif": 400} {
		w := do(h, "GET", target, nil, cookie)
		if w.Code != code || !strings.Contains(w.Header().Get("Content-Type"), "text/html") || !strings.Contains(w.Body.String(), "Go to the overview") {
			t.Fatalf("%s: %d %s", target, w.Code, w.Header().Get("Content-Type"))
		}
	}
	if b := do(h, "GET", "/"+url.PathEscape(xss), nil, cookie).Body.String(); strings.Contains(b, xss) {
		t.Fatal("the 404 page must escape the path")
	}
}

func TestDecideNeedsCSRFOriginAndApprover(t *testing.T) {
	d := newFake()
	s, h := newServer(t, d, Auth{IdentityHeader: "X-User", GroupsHeader: "X-Groups", ApproverGroups: []string{"sec"}})
	alice := map[string]string{"X-User": "alice", "X-Groups": "dev, sec"}
	bob := map[string]string{"X-User": "bob", "X-Groups": "dev"}
	if w := do(h, "GET", "/approvals", nil, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("no identity header: %d", w.Code)
	}
	if b := do(h, "GET", "/approvals", nil, bob).Body.String(); strings.Contains(b, "formaction=") {
		t.Fatal("non-approvers must not see decision buttons")
	}
	tokA := s.csrf(user{Name: "alice"})
	if w := do(h, "POST", "/approvals/ap-1/approve", url.Values{"reason": {"ok"}}, alice); w.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF: %d", w.Code)
	}
	if w := do(h, "POST", "/approvals/ap-1/approve", url.Values{"csrf": {s.csrf(user{Name: "bob"})}}, alice); w.Code != http.StatusForbidden {
		t.Fatalf("another user's CSRF token: %d", w.Code)
	}
	evil := map[string]string{"X-User": "alice", "X-Groups": "sec", "Origin": "https://evil.example"}
	if w := do(h, "POST", "/approvals/ap-1/approve", url.Values{"csrf": {tokA}}, evil); w.Code != http.StatusForbidden {
		t.Fatalf("cross-origin: %d", w.Code)
	}
	// A sandboxed frame and a form of another site sent without a referrer
	// both name their origin "null".
	opaque := map[string]string{"X-User": "alice", "X-Groups": "sec", "Origin": "null"}
	if w := do(h, "POST", "/approvals/ap-1/approve", url.Values{"csrf": {tokA}}, opaque); w.Code != http.StatusForbidden {
		t.Fatalf("opaque origin: %d", w.Code)
	}
	// Origins that only look like the console's own, example.com here.
	for _, o := range []string{"http://example.com:8080", "http://example.com.evil.example", "http://example.com@evil.example", "http://sub.example.com", "example.com"} {
		near := map[string]string{"X-User": "alice", "X-Groups": "sec", "Origin": o}
		if w := do(h, "POST", "/approvals/ap-1/approve", url.Values{"csrf": {tokA}}, near); w.Code != http.StatusForbidden {
			t.Fatalf("origin %s: %d", o, w.Code)
		}
	}
	if len(d.decided) != 0 {
		t.Fatalf("a refused post decided: %v", d.decided)
	}
	if w := do(h, "POST", "/approvals/ap-1/approve", url.Values{"csrf": {s.csrf(user{Name: "bob"})}}, bob); w.Code != http.StatusForbidden {
		t.Fatalf("non-approver: %d", w.Code)
	}
	if w := do(h, "POST", "/approvals/ap-1/delete", url.Values{"csrf": {tokA}}, alice); w.Code != http.StatusBadRequest {
		t.Fatalf("bad decision: %d", w.Code)
	}
	// What a browser sends from the console's own form.
	own := map[string]string{"X-User": "alice", "X-Groups": "dev, sec", "Origin": "http://example.com"}
	w := do(h, "POST", "/approvals/ap-1/deny", url.Values{"csrf": {tokA}, "reason": {"too large"}}, own)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/approvals" || len(d.decided) != 1 || d.decided[0] != "ap-1|deny|alice|too large" {
		t.Fatalf("decision: %d %v %v", w.Code, w.Header(), d.decided)
	}
	// The flash travels in a signed cookie: it shows once, for its user only.
	var flash string
	for _, c := range w.Result().Cookies() {
		if c.Name == flashName {
			flash = c.Value
		}
	}
	withFlash := func(u map[string]string, v string) string {
		m := map[string]string{"Cookie": flashName + "=" + v}
		for k, x := range u {
			m[k] = x
		}
		return do(h, "GET", "/approvals", nil, m).Body.String()
	}
	if !strings.Contains(withFlash(alice, flash), "Approval ap-1: denied") {
		t.Fatal("the decision's flash must show")
	}
	if strings.Contains(withFlash(bob, flash), "ap-1: denied") {
		t.Fatal("a flash signed for alice must not show to bob")
	}
	if strings.Contains(do(h, "GET", "/approvals?flash=Approval+ap-9%3A+approved", nil, alice).Body.String(), "ap-9") {
		t.Fatal("a crafted link must not make the console display text")
	}
}

func TestAPITokensReadCoverageOnly(t *testing.T) {
	tok := "0123456789abcdef0123"
	if _, err := New(&Server{Data: newFake(), Auth: Auth{LocalToken: "x", APITokens: []string{"short"}}}); err == nil {
		t.Fatal("short API tokens must be refused")
	}
	_, h := newServer(t, newFake(), Auth{IdentityHeader: "X-User", APITokens: []string{tok}})
	bearer := map[string]string{"Authorization": "Bearer " + tok}
	w := do(h, "GET", "/api/v1/coverage", nil, bearer)
	var body struct {
		Targets map[string]float64 `json:"targets"`
		Counts  map[string]int     `json:"counts"`
		Rows    []CoverageRow      `json:"rows"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Targets["f1"] != TargetF1 || len(body.Rows) == 0 || body.Counts[StatusMeets] != 1 {
		t.Fatalf("coverage: %d %s", w.Code, w.Body.String())
	}
	if w := do(h, "GET", "/api/v1/coverage", nil, map[string]string{"Authorization": "Bearer wrong-token-0000000"}); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", w.Code)
	}
	if w := do(h, "GET", "/", nil, bearer); w.Code != http.StatusUnauthorized {
		t.Fatalf("API tokens must not open pages: %d", w.Code)
	}
	if w := do(h, "GET", "/api/v1/coverage", nil, map[string]string{"X-User": "alice"}); w.Code != 200 {
		t.Fatalf("signed-in people may read the API: %d", w.Code)
	}
	// A gateway that forwards its own bearer token must not break sign-in.
	if w := do(h, "GET", "/", nil, map[string]string{"X-User": "alice", "Authorization": "Bearer oidc-access-token"}); w.Code != 200 {
		t.Fatalf("pages with a forwarded bearer token: %d", w.Code)
	}
}

func TestSearchPagesAndExport(t *testing.T) {
	d := newFake()
	_, h := newServer(t, d, Auth{LocalToken: "tok"})
	b := do(h, "GET", "/findings?q=severity%3E%3Dhigh&limit=2", nil, cookie).Body.String()
	last := d.searches[len(d.searches)-1]
	if last.Collection != "findings" || last.Query != "severity>=high" || last.Limit != 2 || !strings.Contains(b, "Show more") {
		t.Fatalf("search: %+v", last)
	}
	if !strings.Contains(b, `q=severity%3E%3Dhigh&#43;agent%3A%22spiffe%3A%2F%2Fx%2Fa&#43;b%22`) {
		t.Fatal("a facet value with spaces must be quoted into the query")
	}
	if do(h, "GET", "/findings?limit=99999", nil, cookie); d.searches[len(d.searches)-1].Limit != MaxRows {
		t.Fatal("the row limit must be capped")
	}
	w := do(h, "GET", "/findings/export?collection=findings&format=csv&q=since%3A1h", nil, cookie)
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Disposition"), "cigua-findings.csv") || d.searches[len(d.searches)-1].Limit != MaxDownload {
		t.Fatalf("export: %d %v", w.Code, w.Header())
	}
	d.noStore = true
	if b := do(h, "GET", "/findings", nil, cookie).Body.String(); !strings.Contains(b, "--store-api") {
		t.Fatal("an unconfigured store must say how to configure it")
	}
}

func TestBuildCoverage(t *testing.T) {
	c := BuildCoverage(catalog.Default(), newFake().snap)
	status := map[string]string{}
	for _, r := range c.Rows {
		status[r.ID] = r.Status
	}
	if status["CG-PI-001"] != StatusMeets || status["CG-TOX-001"] != StatusBelow || status["CG-SQL-001"] != StatusUnmeasured ||
		status["CG-AG-002"] != StatusDeterministic {
		t.Fatalf("statuses: %v", status)
	}
	if c.Rows[0].Status != StatusBelow {
		t.Fatal("gaps must sort first")
	}
	sum := 0
	for _, n := range c.Counts {
		sum += n
	}
	if sum != len(c.Rows) {
		t.Fatal("counts must add up")
	}
	for _, g := range c.Gaps() {
		if g.Status != StatusBelow && g.Status != StatusUnmeasured {
			t.Fatalf("gap with status %s", g.Status)
		}
	}
}

func TestCoverageListFiltersSortsAndPages(t *testing.T) {
	snap := newFake().snap
	l := BuildCoverageList(catalog.Default(), snap, url.Values{"status": {StatusMeets}})
	if len(l.Shown) != 1 || l.Shown[0].ID != "CG-PI-001" || l.Pager.Total != 1 {
		t.Fatalf("status filter: %+v", l.Pager)
	}
	all := BuildCoverageList(catalog.Default(), snap, url.Values{})
	if len(all.Shown) != PageSize || all.Pager.Pages < 2 || all.Pager.Next == "" || all.Pager.Prev != "" {
		t.Fatalf("paging: %d %+v", len(all.Shown), all.Pager)
	}
	p2 := BuildCoverageList(catalog.Default(), snap, url.Values{"page": {"2"}})
	if p2.Pager.Page != 2 || p2.Shown[0].ID == all.Shown[0].ID || p2.Pager.Prev == "" {
		t.Fatalf("page 2: %+v", p2.Pager)
	}
	byF1 := BuildCoverageList(catalog.Default(), snap, url.Values{"sort": {"f1"}, "dir": {"desc"}})
	if byF1.Shown[0].ID != "CG-PI-001" {
		t.Fatalf("sort by F1 desc: %s", byF1.Shown[0].ID)
	}
	if far := BuildCoverageList(catalog.Default(), snap, url.Values{"page": {"999"}}); far.Pager.Page != far.Pager.Pages {
		t.Fatal("a page past the end shows the last page")
	}
	if got := sortLink(url.Values{"sort": {"f1"}, "page": {"3"}}, "f1"); !strings.Contains(got, "dir=desc") || strings.Contains(got, "page=") {
		t.Fatalf("sort link: %s", got)
	}
}

func TestInventoryRegisterAndAgents(t *testing.T) {
	snap := newFake().snap
	v := BuildInventory(snap, nil, url.Values{}, time.Now())
	if len(v.Register) != 1 || !v.Register[0].Expired || len(v.Register[0].Missing) == 0 {
		t.Fatalf("register: %+v", v.Register)
	}
	if v.Tab != tabAssets || v.Total != 4 || v.Registered != 1 || v.Incomplete != 1 || v.FailTotal != 1 {
		t.Fatalf("counts: %+v", v)
	}
	if f := BuildInventory(snap, nil, url.Values{"kind": {"agent"}}, time.Now()); len(f.Assets) != 1 || f.Assets[0].Spec.Name != "rogue-agent" {
		t.Fatalf("kind filter: %+v", f.Assets)
	}
	if f := BuildInventory(snap, nil, url.Values{keyRegister: {regNone}}, time.Now()); len(f.Rows) != 3 {
		t.Fatalf("register filter: %d rows", len(f.Rows))
	}
	a := BuildAgents(snap)
	if len(a.Unpolicied) != 1 || a.Unpolicied[0].Spec.Name != "rogue-agent" {
		t.Fatalf("unpolicied agents: %+v", a.Unpolicied)
	}
}

func TestApprovalsSplit(t *testing.T) {
	v := BuildApprovals(newFake().approvals)
	if len(v.Pending) != 1 || v.Pending[0].ID != "ap-1" || len(v.Decided) != 1 || v.Decided[0].ID != "ap-0" {
		t.Fatalf("split: %+v", v)
	}
}

func TestBarsLevels(t *testing.T) {
	bs := bars([]Bucket{{Total: 0}, {Total: 1, Blocked: 1}, {Total: 100, Blocked: 50}})
	if bs[0].Level != 0 || bs[1].Level != 1 || bs[2].Level != 10 || bs[2].Block != 5 {
		t.Fatalf("levels: %+v", bs)
	}
}

func TestShortIsRuneSafe(t *testing.T) {
	if got := short("spiffe://é/ñ/agent", 6); got != "spiff…" || short("añb", 3) != "añb" {
		t.Fatalf("short: %q", got)
	}
	if got := short("ééééé", 3); got != "éé…" {
		t.Fatalf("multi-byte: %q", got)
	}
}

// A browser names the origin of a form post "null" when the page's referrer
// policy is no-referrer, which the CSRF check refuses: the policy has to
// leave the console's own forms their origin and send nothing to another site.
func TestReferrerPolicyLeavesFormsTheirOrigin(t *testing.T) {
	_, h := newServer(t, newFake(), Auth{LocalToken: "tok"})
	for _, p := range []string{"/approvals", "/", "/?token=tok", "/static/console.css"} {
		if got := do(h, "GET", p, nil, cookie).Header().Get("Referrer-Policy"); got != "same-origin" {
			t.Errorf("%s: Referrer-Policy %q, want same-origin", p, got)
		}
	}
}

// An asset with a failing check comes first, a posture result links to the
// asset it names, and the exact name wins over a name that is only part of
// the resource.
func TestInventoryRanksAndLinksAssets(t *testing.T) {
	snap := Snapshot{
		Assets: []v1alpha1.AIAsset{
			{Spec: v1alpha1.AIAssetSpec{Kind: "mcp_server", Name: "git", Location: ".mcp.json#git", Properties: map[string]string{"config": ".mcp.json"}}},
			{Spec: v1alpha1.AIAssetSpec{Kind: "mcp_server", Name: "github", Location: ".mcp.json#github",
				Properties: map[string]string{"config": ".mcp.json", "secrets_in_config": "true", "transport": "stdio"}}},
			{Spec: v1alpha1.AIAssetSpec{Kind: "model", Name: "m.pkl", Location: "models/m.pkl", Digest: "sha256:1"}},
		},
		Findings: []ReportResult{{Policy: "CG-POS-003", Rule: "secrets", Result: resultFail, Severity: "high", Resource: "mcp_server/github", Remediation: "use a secret store"}},
		AgentPolicies: []*v1alpha1.AgentPolicy{{ObjectMeta: metav1.ObjectMeta{Name: "dev"}, Spec: v1alpha1.AgentPolicySpec{
			Allow: []v1alpha1.ToolRule{{Server: "github", Tool: "list_issues"}}, Deny: []v1alpha1.ToolRule{{Server: "github", Tool: "delete_repo"}}}}},
	}
	v := BuildInventory(snap, nil, url.Values{}, time.Now())
	if len(v.Rows) != 3 || v.Rows[0].Asset.Spec.Name != "github" || v.Rows[0].Reason() != "1 failing check" || v.Rows[0].Severity != "high" || v.Problems != 1 {
		t.Fatalf("rows: %+v", v.Rows)
	}
	if v.Rows[1].Severity != "" || v.Rows[1].Checks != 0 {
		t.Fatalf("git took github's check: %+v", v.Rows[1])
	}
	p := BuildInventory(snap, nil, url.Values{keyTab: {tabPosture}}, time.Now())
	if l := p.AssetOf(p.Findings[0]); l == nil || l.Label != "github" {
		t.Fatalf("posture result links to %+v", l)
	}
	d, ok := BuildAssetDetail(snap, Intel{}, "", "github", time.Now())
	if !ok || len(d.Failing) != 1 || len(d.Siblings) != 1 || d.Siblings[0].Asset.Spec.Name != "git" || d.Config != ".mcp.json" {
		t.Fatalf("detail: %+v", d)
	}
	if len(d.Policies) != 1 || !strings.Contains(d.Policies[0].How, "1 tool allowed") || !strings.Contains(d.Policies[0].How, "1 denied") {
		t.Fatalf("policies: %+v", d.Policies)
	}
	var secret bool
	for _, f := range d.Facts {
		secret = secret || (f.Label == "Secrets in its config" && f.Value == "Yes" && f.Tone == "bad")
	}
	if !secret {
		t.Fatalf("facts: %+v", d.Facts)
	}
}

// Links look like links: no link class in the style sheet takes the text's
// color, and every item of the navigation has an icon that exists.
func TestLinksLookClickable(t *testing.T) {
	b, err := staticFS.ReadFile("static/console.css")
	if err != nil {
		t.Fatal(err)
	}
	css := string(b)
	for _, bad := range []string{".row-link{color:var(--text)", ".row-link{text-decoration:none", ".assets .name{color:var(--text)"} {
		if strings.Contains(css, bad) {
			t.Errorf("a link looks like plain text: %s", bad)
		}
	}
	for _, g := range navLayout {
		for _, p := range g.pages {
			_, rule, ok := strings.Cut(css, ".ni-"+p+"{--ico:url(")
			if !ok {
				t.Errorf("navigation item %s has no icon", p)
				continue
			}
			file, _, _ := strings.Cut(rule, ")")
			if _, err := staticFS.ReadFile("static/" + file); err != nil {
				t.Errorf("icon of %s: %v", p, err)
			}
		}
	}
}
