package console

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

func TestPostureScoreNeverRoundsAFailureToFull(t *testing.T) {
	var rs []ReportResult
	for range 199 {
		rs = append(rs, ReportResult{Result: "pass"})
	}
	rs = append(rs, ReportResult{Result: resultFail, Severity: "critical"}, ReportResult{Result: "skip"})
	p := buildPosture(rs)
	if !p.Measured || p.Checks != 200 || p.Score != 99 || p.Fail != 1 {
		t.Fatalf("199 of 200 pass is 99%%, skipped checks do not count: %+v", p)
	}
	if len(p.BySeverity) != 1 || p.BySeverity[0].Key != "critical" || p.BySeverity[0].Href != "/inventory?result=fail&severity=critical" {
		t.Fatalf("failing by severity links to the filtered list: %+v", p.BySeverity)
	}
	if p := buildPosture(nil); p.Measured || p.Score != 0 {
		t.Fatalf("no results is not measured, not 0%%: %+v", p)
	}
}

func TestFindingCountsLinkToTheFilteredList(t *testing.T) {
	f := buildFindingCounts(map[string][]domain.FacetCount{"severity": {{Value: "HIGH", Count: 3}, {Value: "critical", Count: 1}}}, "7d")
	if f.Total != 4 || len(f.Rows) != 2 || f.Rows[0].Key != "critical" {
		t.Fatalf("critical first, case folded: %+v", f)
	}
	if want := "/findings?q=" + url.QueryEscape("severity:high since:7d"); f.Rows[1].Href != want {
		t.Fatalf("href %q, want %q", f.Rows[1].Href, want)
	}
}

func TestRiskiestAssetsRankByWorstProblem(t *testing.T) {
	snap := newFake().snap
	snap.Findings = append(snap.Findings,
		ReportResult{Result: resultFail, Severity: "medium", Resource: "Deployment/rag"},
		ReportResult{Result: resultFail, Severity: "medium", Resource: "Deployment/rag"},
		ReportResult{Result: "pass", Severity: "critical", Resource: "Deployment/ok"})
	in := newFake()
	intel, _ := in.Intel(t.Context())
	got := riskiest(snap, intel.Advisories, 5)
	var names []string
	for _, r := range got {
		names = append(names, r.Name+":"+r.Severity+":"+r.Reason)
	}
	want := "leftpad-ai:critical:Malicious package|vllm:high:1 failing check|rag:medium:2 failing checks"
	if strings.Join(names, "|") != want {
		t.Fatalf("got %s\nwant %s", strings.Join(names, "|"), want)
	}
	if got[0].Href != "/inventory/asset?name=leftpad-ai&ns=ml" || !strings.HasPrefix(got[1].Href, "/inventory?") {
		t.Fatalf("an inventoried asset links to its page, a bare resource to the filtered list: %+v", got)
	}
}

func TestAllClearSaysOnlyMeasuredGoodNews(t *testing.T) {
	passed := true
	o := Overview{Pending: 0, Quarantined: -1, Firing: 0, LatestPassed: &passed}
	if got := joinAnd(allClear(o)); got != "no tool call waits for approval, no alert rule is firing and the latest red-team gate passed" {
		t.Fatalf("unknown quarantines and unmeasured posture are not good news: %q", got)
	}
}

func TestColumnsScaleToThePeak(t *testing.T) {
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	c := columns([]Bucket{{Start: now, Total: 0}, {Start: now.Add(time.Hour), Total: 50, Blocked: 1}, {Start: now.Add(2 * time.Hour), Total: 100, Blocked: 50}})
	if c.Cols[0].H != 0 || c.Cols[2].H != chartH-4 || c.Cols[1].BH != 1 || c.Cols[2].Y+c.Cols[2].H != chartH {
		t.Fatalf("zero is flat, the peak fills the box, a tiny value stays visible: %+v", c.Cols)
	}
	if c.Ticks[0] != "00:00" {
		t.Fatalf("ticks: %v", c.Ticks)
	}
}

func TestSetupStripHides(t *testing.T) {
	s, h := newServer(t, newFake(), Auth{LocalToken: "tok"})
	if b := do(h, "GET", "/", nil, cookie).Body.String(); !strings.Contains(b, "Finish setup") {
		t.Fatal("a missing source shows the setup strip")
	}
	if w := do(h, "POST", "/setup/hide", url.Values{}, cookie); w.Code != http.StatusForbidden {
		t.Fatalf("hiding needs the CSRF token: %d", w.Code)
	}
	w := do(h, "POST", "/setup/hide", url.Values{"csrf": {s.csrf(user{Name: "local"})}}, cookie)
	set := w.Header().Get("Set-Cookie")
	if w.Code != http.StatusSeeOther || !strings.Contains(set, setupHiddenName+"=1") || !strings.Contains(set, "HttpOnly") {
		t.Fatalf("hide: %d %q", w.Code, set)
	}
	hidden := map[string]string{"Cookie": cookieName + "=tok; " + setupHiddenName + "=1"}
	if b := do(h, "GET", "/", nil, hidden).Body.String(); strings.Contains(b, "Finish setup") {
		t.Fatal("a hidden strip stays hidden")
	}
}

func TestOverviewNeverShowsAGapAsGreen(t *testing.T) {
	_, h := newServer(t, newFake(), Auth{LocalToken: "tok"})
	b := do(h, "GET", "/", nil, cookie).Body.String()
	if !strings.Contains(b, `<span class="key k-off" aria-hidden="true"></span><a href="/detectors?status=not+measured">Not measured</a>`) {
		t.Fatal("not measured is gray in the coverage legend")
	}
	if strings.Contains(b, "—") || strings.Contains(b, ">–<") {
		t.Fatal("the overview shows no dash placeholders")
	}
}
