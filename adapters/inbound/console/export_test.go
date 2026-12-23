package console

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

var alice = map[string]string{"X-User": "alice"}

func TestTableDownloadsMatchTheFilteredPage(t *testing.T) {
	_, h := newServer(t, newFake(), Auth{IdentityHeader: "X-User"})
	// Every filtered row, across pages: the catalog has more runtime ids
	// than one page holds.
	w := do(h, "GET", "/detectors?status=not+measured&format=csv&page=2", nil, alice)
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/csv") ||
		!strings.Contains(w.Header().Get("Content-Disposition"), `filename="cigua-detectors-`) {
		t.Fatalf("csv: %d %v", w.Code, w.Header())
	}
	rows, err := csv.NewReader(strings.NewReader(w.Body.String())).ReadAll()
	if err != nil || rows[0][0] != "id" || len(rows) <= PageSize+1 {
		t.Fatalf("want every unmeasured id, got %d rows (%v)", len(rows), err)
	}
	for _, r := range rows[1:] {
		if r[4] != StatusUnmeasured {
			t.Fatalf("filter ignored: %v", r)
		}
	}
	// JSON keyed by header; a named table of a page with several.
	w = do(h, "GET", "/inventory?format=json&table=posture", nil, alice)
	var posture []map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &posture); err != nil || len(posture) != 1 || posture[0]["policy"] != "CG-POS-004" {
		t.Fatalf("posture json: %v %s", err, w.Body.String())
	}
	if !strings.Contains(w.Header().Get("Content-Disposition"), "cigua-inventory-posture-") {
		t.Fatalf("file name: %s", w.Header().Get("Content-Disposition"))
	}
	if w := do(h, "GET", "/inventory?format=csv&table=nope", nil, alice); w.Code != http.StatusNotFound {
		t.Fatalf("unknown table: %d", w.Code)
	}
	// Pages that have tables all download.
	for _, p := range []string{"/routes", "/routes/openai-route", "/plugins", "/agents", "/redteam", "/approvals", "/alerts",
		"/supply-chain", "/intel", "/benchmarks", "/redteam/library", "/audit", "/quarantines", "/tool-calls"} {
		if w := do(h, "GET", p+"?format=csv", nil, alice); w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Content-Disposition"), "attachment") {
			t.Fatalf("%s: %d", p, w.Code)
		}
	}
	// A page without tables refuses instead of drawing HTML.
	if w := do(h, "GET", "/sources?format=csv", nil, alice); w.Code != http.StatusNotFound {
		t.Fatalf("sources: %d", w.Code)
	}
}

func TestDownloadsAreSafe(t *testing.T) {
	_, h := newServer(t, newFake(), Auth{IdentityHeader: "X-User"})
	// Approval arguments never leave the page.
	w := do(h, "GET", "/approvals?format=json&table=pending", nil, alice)
	if !strings.Contains(w.Body.String(), `"ap-1"`) || strings.Contains(w.Body.String(), "480") {
		t.Fatalf("approval arguments exported: %s", w.Body.String())
	}
	// Spreadsheet formulas are neutralized.
	for in, want := range map[string]string{"=HYPERLINK(1)": "'=HYPERLINK(1)", "+1": "'+1", "-2": "'-2", "@x": "'@x", "plain": "plain", "": ""} {
		if got := csvSafe(in); got != want {
			t.Fatalf("csvSafe(%q) = %q", in, got)
		}
	}
	// API tokens cannot download pages.
	_, h = newServer(t, newFake(), Auth{IdentityHeader: "X-User", APITokens: []string{"backstage-token-0123456789"}})
	if w := do(h, "GET", "/inventory?format=csv", nil, map[string]string{"Authorization": "Bearer backstage-token-0123456789"}); w.Code == http.StatusOK {
		t.Fatalf("API token downloaded a page: %d", w.Code)
	}
	// Download links keep the filters and nothing else.
	got := exportHref(url.Values{"q": {"x"}, "flash": {"pwned"}, "page": {"3"}}, "assets", "csv")
	if got != "?format=csv&q=x&table=assets" {
		t.Fatalf("exportHref: %s", got)
	}
	// "is not" stays "not" and nothing else: a crafted op. value is dropped.
	if got := exportHref(url.Values{"op.agent": {"<b>"}, "agent": {"a"}}, "decided", "csv"); got != "?agent=a&format=csv&table=decided" {
		t.Fatalf("exportHref: %s", got)
	}
}

// TestDownloadsKeepTheBarsFilters downloads each table with the link the
// filtered page builds (exportHref): the redesign's filters (several values,
// "is not", tool class, the alerts tab) must reach the download, or it holds
// rows the page leaves out, or exactly the ones it excludes.
func TestDownloadsKeepTheBarsFilters(t *testing.T) {
	_, h := newServer(t, newFake(), Auth{IdentityHeader: "X-User"})
	rows := func(page, table string) int {
		t.Helper()
		path, raw, _ := strings.Cut(page, "?")
		q, err := url.ParseQuery(raw)
		if err != nil {
			t.Fatal(err)
		}
		href := exportHref(q, table, fmtCSV)
		recs, err := csv.NewReader(strings.NewReader(do(h, "GET", path+href, nil, alice).Body.String())).ReadAll()
		if err != nil {
			t.Fatalf("%s %s: %v", page, href, err)
		}
		return len(recs) - 1
	}
	for page, want := range map[string]int{
		"/approvals": 1, // ap-0
		"/approvals?agent=spiffe://x/a&op.agent=not":       0, // the page excludes the only agent
		"/approvals?class=privileged":                      0, // no tool is classed privileged
		"/approvals?agent=spiffe://x/b&agent=spiffe://x/a": 1,
	} {
		if got := rows(page, "decided"); got != want {
			t.Errorf("%s: the download has %d decided rows, the page %d", page, got, want)
		}
	}
	if got := rows("/alerts?tab=muted", "suppressions"); got != 2 {
		t.Errorf("muted tab: the download has %d mutes, the page 2", got)
	}
}

func TestPageFilters(t *testing.T) {
	q := func(s string) url.Values { v, _ := url.ParseQuery(s); return v }
	f := newFake()
	snap := f.snap
	snap.Routes = append(snap.Routes, &v1alpha1.GatewayPolicy{ObjectMeta: metav1.ObjectMeta{Name: "chat"},
		Spec: v1alpha1.GatewayPolicySpec{TargetRef: "chat", Profile: "default", RequestsPerMinute: 60, TokensPerMinute: 1000}})
	rv := BuildRoutes(nil, snap)
	if v := FilterRoutes(rv, q("protocol=LLM_CHAT")); len(v.Routes) != 1 || v.Routes[0].Policy.Name != "chat" || v.Filters.Total != 2 {
		t.Fatalf("protocol: %+v", v.Filters)
	}
	if v := FilterRoutes(rv, q("risk=with+risks&q=openai")); len(v.Routes) != 1 || len(v.Filters.Chips) != 2 {
		t.Fatalf("risk: %d %v", len(v.Routes), v.Filters.Chips)
	}
	pv := BuildPlugins(nil, snap)
	if v := FilterPlugins(pv, q("state=not+pinned")); len(v.Plugins) != 1 {
		t.Fatal("ml:1 is not pinned by digest")
	}
	if v := FilterPlugins(pv, q("q=CG-TOX-001&state=not+ready")); len(v.Plugins) != 0 {
		t.Fatal("the plugin is ready")
	}
	cs := BuildCampaigns(snap)
	if v := FilterCampaigns(cs, q("gate=failed")); len(v.Campaigns) != 1 {
		t.Fatal("gate failed")
	}
	if v := FilterCampaigns(cs, q("gate=passed")); len(v.Campaigns) != 0 || v.Filters.Total != 1 {
		t.Fatal("gate passed")
	}
	av := BuildApprovals(f.approvals)
	if v := FilterApprovals(av, q("status=used"), nil, "", time.Now()); len(v.Pending) != 0 || len(v.Decided) != 1 {
		t.Fatalf("decision filter shows decided only: %d %d", len(v.Pending), len(v.Decided))
	}
	if v := FilterApprovals(av, q("q=refund"), nil, "", time.Now()); len(v.Pending) != 1 || len(v.Decided) != 1 {
		t.Fatal("search covers both lists")
	}
	if v := FilterAgents(BuildAgents(snap), q("q=spiffe://x/a")); len(v.Policies) != 1 {
		t.Fatal("agent id search")
	}
	if v := FilterAgents(BuildAgents(snap), q("default=allow")); len(v.Policies) != 0 {
		t.Fatal("default action")
	}
}

func TestFilteredPagesRender(t *testing.T) {
	_, h := newServer(t, newFake(), Auth{IdentityHeader: "X-User"})
	for p, want := range map[string]string{
		"/routes?risk=none":           "No route matches these filters",
		"/plugins?state=not+ready":    "No plugin matches these filters",
		"/redteam?gate=passed":        "No campaign matches these filters",
		"/agents?q=nobody":            "No agent policy matches these filters",
		"/approvals?status=denied":    "No waiting call matches these filters",
		"/alerts?state=never":         "No rule matches these filters",
		"/supply-chain?trust=revoked": "evil-skill",
		"/quarantines?q=nobody":       "Search quarantines and grants",
		"/inventory":                  "format=csv&amp;table=assets",
		"/routes":                     "format=json&amp;table=routes",
	} {
		w := do(h, "GET", p, nil, alice)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), want) {
			t.Fatalf("%s: %d, want %q", p, w.Code, want)
		}
	}
	if b := do(h, "GET", "/supply-chain?trust=revoked", nil, alice).Body.String(); strings.Contains(b, "pdf-skill") {
		t.Fatal("trust filter ignored")
	}
}
