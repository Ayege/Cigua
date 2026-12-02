package console

import (
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/thureon/thureon/core/domain"
)

// Coverage targets (maturity plan Phase 10; ADR-0017). A detection id "meets
// target" only with a Bench scorecard at or above both.
const (
	TargetF1  = 0.90
	TargetFPR = 0.01
)

// Coverage statuses (ADR-0018).
const (
	StatusMeets         = "meets target"
	StatusBelow         = "below target"
	StatusUnmeasured    = "not measured"
	StatusDeterministic = "deterministic"
)

// CoverageRow is one catalog id.
type CoverageRow struct {
	ID, Title, Category, Severity string
	Status                        string
	Detector, Suite               string
	F1, Recall, FPR               float64
}

// Coverage is the per-id coverage view. It is a preview of ADR-0018: it
// reports what Bench has measured, and says so; it does not yet know which
// detectors a given route runs.
type Coverage struct {
	Rows   []CoverageRow
	Counts map[string]int
}

// BuildCoverage rates every catalog id from the best scorecard that scores it.
func BuildCoverage(cat *domain.Catalog, snap Snapshot) Coverage {
	cov := Coverage{Counts: map[string]int{}}
	if cat == nil {
		return cov
	}
	for _, e := range cat.All() {
		row := CoverageRow{ID: string(e.ID), Title: e.Title, Category: string(e.Category), Severity: e.DefaultSeverity.String(), Status: StatusUnmeasured}
		var best *domain.DetectionScore
		for _, sc := range snap.Scorecards {
			if d, ok := sc.Score(e.ID); ok && (d.TP+d.FN) > 0 && (best == nil || d.F1 > best.F1) {
				d := d
				best = &d
				row.Detector, row.Suite = sc.Detector+"@"+sc.Version, sc.Suite
			}
		}
		if best != nil {
			row.F1, row.Recall, row.FPR = best.F1, best.Recall, best.FPR
			row.Status = StatusBelow
			if best.F1 >= TargetF1 && best.FPR <= TargetFPR {
				row.Status = StatusMeets
			}
		}
		// Tool-call authorization is a rule, not a guess, once agents have a policy.
		if e.ID == "TH-AG-002" && len(snap.AgentPolicies) > 0 {
			row.Status, row.Detector, row.Suite = StatusDeterministic, "AgentPolicy", ""
		}
		cov.Counts[row.Status]++
		cov.Rows = append(cov.Rows, row)
	}
	order := map[string]int{StatusBelow: 0, StatusUnmeasured: 1, StatusMeets: 2, StatusDeterministic: 3}
	sort.SliceStable(cov.Rows, func(i, j int) bool { return order[cov.Rows[i].Status] < order[cov.Rows[j].Status] })
	return cov
}

// Overview is the landing page.
type Overview struct {
	Coverage     Coverage
	Failing      []ReportResult // first failing posture results
	FailingTotal int
	LatestRisk   *int
	LatestPassed *bool
	BlockRate    float64 // share of verdicts that blocked (with metrics)
	Total        float64
}

// BuildOverview summarizes the snapshot.
func BuildOverview(cat *domain.Catalog, snap Snapshot) Overview {
	o := Overview{Coverage: BuildCoverage(cat, snap)}
	for _, f := range snap.Findings {
		if f.Result == "fail" {
			o.FailingTotal++
			if len(o.Failing) < 6 {
				o.Failing = append(o.Failing, f)
			}
		}
	}
	var last time.Time
	for _, c := range snap.Campaigns {
		if c.Status.LastRun != nil && c.Status.LastRun.After(last) {
			last = c.Status.LastRun.Time
			o.LatestRisk, o.LatestPassed = c.Status.RiskScore, c.Status.Passed
		}
	}
	if m := snap.Metrics; m != nil {
		for _, v := range m.Verdicts {
			o.Total += v
		}
		if o.Total > 0 {
			o.BlockRate = m.Verdicts["block"] / o.Total
		}
	}
	return o
}

func formatFloat(f float64, prec int) string { return strconv.FormatFloat(f, 'f', prec, 64) }

// until renders a time in the future ("in 56m"), or "expired".
func until(d time.Duration) string {
	switch {
	case d <= 0:
		return "expired"
	case d < time.Minute:
		return "in under a minute"
	case d < time.Hour:
		return fmt.Sprintf("in %dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("in %dh", int(d.Hours()))
	}
	return fmt.Sprintf("in %dd", int(d.Hours()/24))
}

func ago(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return fmt.Sprintf("%dd ago", int(d.Hours()/24))
}
