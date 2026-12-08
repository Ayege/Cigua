package k8s

import (
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ayege/cigua/api/v1alpha1"
)

// status.recentRuns keeps each run with a readable report once, oldest
// first, across spec changes, for the console's risk trend (B252).
func TestCampaignKeepsRecentRuns(t *testing.T) {
	e := newCampaignEnv(t, scheduledCampaign("nightly"), nil,
		scheduledRun("nightly", "tue", "1", "Failed", "2026-12-02T02:10:00Z", `{"risk":64,"passed":false,"attempted":24,"succeeded":14}`),
		scheduledRun("nightly", "mon", "1", "Succeeded", "2026-12-01T02:10:00Z", passingReport),
		scheduledRun("nightly", "wed", "1", "Error", "2026-12-03T02:10:00Z", ""))
	e.reconcile()
	runs := e.campaign().Status.RecentRuns
	if len(runs) != 2 || runs[0].RiskScore != 5 || !runs[0].Passed || runs[1].RiskScore != 64 || runs[1].Passed || runs[1].Succeeded != 14 || runs[1].Generation != 1 {
		t.Fatalf("two reported runs, oldest first; a run without a report is not one: %+v", runs)
	}
	e.reconcile()
	if got := e.campaign().Status.RecentRuns; len(got) != 2 {
		t.Fatalf("a run is recorded once, got %d", len(got))
	}

	e.edit(func(c *v1alpha1.RedTeamCampaign) { c.Spec.Target = "http://other.ai.svc/v1" })
	e.reconcile()
	e.wantNoResult("after the spec changed")
	if got := e.campaign().Status.RecentRuns; len(got) != 2 || got[1].Generation != 1 {
		t.Fatalf("the history survives a spec change and names the generation: %+v", got)
	}
	e.create(scheduledRun("nightly", "thu", "2", "Succeeded", "2026-12-04T02:10:00Z", `{"risk":3,"passed":true,"attempted":24,"succeeded":0}`))
	e.reconcile()
	if got := e.campaign().Status.RecentRuns; len(got) != 3 || got[2].Generation != 2 || got[2].RiskScore != 3 {
		t.Fatalf("the run of generation 2 is appended: %+v", got)
	}
}

// Each run records the attack library it ran, so a library change after an
// image upgrade shows in status and in the run history, and a failed gate
// says why (B324).
func TestCampaignRecordsTheAttackLibraryOfEachRun(t *testing.T) {
	e := newCampaignEnv(t, scheduledCampaign("nightly"), nil,
		scheduledRun("nightly", "mon", "1", "Succeeded", "2026-12-01T02:10:00Z", `{"risk":5,"passed":true,"library_version":"2026.11.1"}`),
		scheduledRun("nightly", "tue", "1", "Failed", "2026-12-02T02:10:00Z",
			`{"risk":5,"passed":false,"library_version":"2026.12.1","reasons":["the baseline ran attack library 2026.11.1 and this run ran 2026.12.1: the risk scores are not comparable"]}`))
	e.reconcile()
	c := e.campaign()
	if runs := c.Status.RecentRuns; len(runs) != 2 || runs[0].LibraryVersion != "2026.11.1" || runs[1].LibraryVersion != "2026.12.1" {
		t.Fatalf("each run names its library: %+v", runs)
	}
	if c.Status.LibraryVersion != "2026.12.1" {
		t.Fatalf("status names the library of the last run: %q", c.Status.LibraryVersion)
	}
	if cond := e.condition("LastRunSucceeded"); cond.Reason != "GateFailed" || !strings.Contains(cond.Message, "attack library 2026.11.1") {
		t.Fatalf("a failed gate says why: %+v", cond)
	}
}

func TestRecordRunIsBounded(t *testing.T) {
	var h []v1alpha1.CampaignRun
	start := time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC)
	for i := range maxRecentRuns + 5 {
		h = recordRun(h, v1alpha1.CampaignRun{Finished: metav1.NewTime(start.Add(time.Duration(i) * 24 * time.Hour)), Generation: 1, RiskScore: i})
	}
	if len(h) != maxRecentRuns || h[0].RiskScore != 5 || h[len(h)-1].RiskScore != maxRecentRuns+4 {
		t.Fatalf("keeps the newest %d, oldest first: first %d last %d (%d)", maxRecentRuns, h[0].RiskScore, h[len(h)-1].RiskScore, len(h))
	}
	late := recordRun(h, v1alpha1.CampaignRun{Finished: metav1.NewTime(start.Add(-time.Hour)), Generation: 1})
	if len(late) != maxRecentRuns || late[0].RiskScore != 5 {
		t.Fatalf("an old run beyond the bound drops out, got first %+v", late[0])
	}
}
