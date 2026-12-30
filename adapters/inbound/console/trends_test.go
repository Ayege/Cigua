package console

import (
	"net/url"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/domain"
)

var (
	trendGood  = domain.DetectionScore{ID: "CG-PI-001", TP: 95, FN: 5, FP: 1, TN: 199, F1: 0.95, Recall: 0.95, FPR: 0.005}
	trendBelow = domain.DetectionScore{ID: "CG-TOX-001", TP: 60, FN: 40, FP: 2, TN: 98, F1: 0.7, Recall: 0.6, FPR: 0.02}
	trendDay   = time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
)

func trendCard(det, ver, suite string, at int, ds ...domain.DetectionScore) domain.Scorecard {
	return domain.Scorecard{Detector: det, Version: ver, Suite: suite, Created: trendDay.AddDate(0, 0, at), Samples: 200, Detections: ds}
}

func trendRun(at, risk int, passed bool, gen int64) v1alpha1.CampaignRun {
	return v1alpha1.CampaignRun{Finished: metav1.NewTime(trendDay.AddDate(0, 0, at)), Generation: gen, RiskScore: risk, Passed: passed, Attempted: 10, Succeeded: risk / 10}
}

func TestBenchTrends(t *testing.T) {
	snap := Snapshot{Scorecards: []domain.Scorecard{
		trendCard("ml", "3", "seed", 2, trendGood, trendGood),
		trendCard("ml", "1", "seed", 0, trendGood, trendGood),
		trendCard("ml", "2", "seed", 1, trendGood, trendBelow),
		trendCard("regex", "1", "seed", 0, trendGood),
	}}
	got := snap.BenchTrends(url.Values{})
	if len(got) != 1 || got[0].Name != "ml · seed" {
		t.Fatalf("one series: a single scorecard is no trend: %+v", got)
	}
	p := got[0].Points
	if len(p) != 3 || p[0].Label != "1" || p[1].Label != "2" || p[2].Label != "3" {
		t.Fatalf("oldest first, labelled by version: %+v", p)
	}
	if p[0].Value != "2 / 2" || p[0].Level != 10 || p[0].Bad || p[1].Value != "1 / 2" || p[1].Level != 5 || !p[1].Bad || p[2].Bad {
		t.Fatalf("share of ids meeting the target; the fall is marked: %+v", p)
	}
	if got := snap.BenchTrends(url.Values{"detector": {"regex"}}); len(got) != 0 {
		t.Fatalf("the detector filter applies: %+v", got)
	}

	snap.Scorecards = nil
	for i := range maxTrendPoints + 3 {
		snap.Scorecards = append(snap.Scorecards, trendCard("ml", "same", "seed", i, trendGood))
	}
	p = snap.BenchTrends(url.Values{})[0].Points
	if len(p) != maxTrendPoints || p[0].Label != trendDay.AddDate(0, 0, 3).Format("Jan 2") || !strings.Contains(p[0].Note, "same") {
		t.Fatalf("the newest %d runs, labelled by date when versions repeat: %+v", maxTrendPoints, p[0])
	}
}

func TestRiskTrend(t *testing.T) {
	c := &v1alpha1.RedTeamCampaign{ObjectMeta: metav1.ObjectMeta{Name: "nightly"}}
	c.Status.RecentRuns = []v1alpha1.CampaignRun{trendRun(0, 40, true, 1)}
	if campaignDetail(c).RiskTrend() != nil {
		t.Fatal("one run is no trend")
	}
	c.Status.RecentRuns = []v1alpha1.CampaignRun{trendRun(2, 30, true, 2), trendRun(0, 40, true, 1), trendRun(1, 64, false, 1)}
	tr := campaignDetail(c).RiskTrend()
	if tr == nil || len(tr.Points) != 3 {
		t.Fatalf("three runs: %+v", tr)
	}
	p := tr.Points
	if p[0].Value != "40" || p[1].Value != "64" || p[2].Value != "30" || p[1].Level != 6 || !p[1].Bad || p[0].Bad || p[2].Bad {
		t.Fatalf("oldest first, risk on a 0..100 scale, the failed gate marked: %+v", p)
	}
	if !strings.Contains(p[1].Note, "6 of 10 attacks succeeded; gate failed; spec generation 1") || p[1].When != "2026-12-02 03:00 UTC" {
		t.Fatalf("the note says it in words: %+v", p[1])
	}
}

func TestTrendPages(t *testing.T) {
	d := newFake()
	d.snap.Scorecards = append(d.snap.Scorecards, trendCard("ml", "0", "seed", -3, trendGood, trendGood))
	d.snap.Campaigns[0].Status.RecentRuns = []v1alpha1.CampaignRun{trendRun(0, 40, true, 1), trendRun(1, 64, false, 1)}
	_, h := newServer(t, d, Auth{LocalToken: "tok"})

	body := do(h, "GET", "/benchmarks", nil, cookie).Body.String()
	for _, want := range []string{"Bench history", "<h3>ml · seed</h3>", `class="chart trend" role="img"`, "Show the numbers", "✕ fewer ids meet the target than the run before"} {
		if !strings.Contains(body, want) {
			t.Errorf("/benchmarks lacks %q", want)
		}
	}
	if body := do(h, "GET", "/benchmarks?detector=nope", nil, cookie).Body.String(); strings.Contains(body, "Bench history") {
		t.Error("no history for a filter that matches nothing")
	}

	body = do(h, "GET", "/redteam/nightly", nil, cookie).Body.String()
	for _, want := range []string{"Risk over time", "baseline 40", `aria-label="Risk of nightly over its last 2 runs`, `<div class="bar h6"><div class="blk h10"></div></div><span>Dec 2 ✕</span>`, "gate failed; spec generation 1"} {
		if !strings.Contains(body, want) {
			t.Errorf("/redteam/nightly lacks %q", want)
		}
	}
	if strings.Contains(body, "style=") {
		t.Error("the CSP forbids inline styles")
	}
	d.snap.Campaigns[0].Status.RecentRuns = nil
	if body := do(h, "GET", "/redteam/nightly", nil, cookie).Body.String(); !strings.Contains(body, "The chart appears after two runs with a report.") {
		t.Error("without history the card says when the chart appears")
	}
}
