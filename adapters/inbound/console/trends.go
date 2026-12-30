package console

import (
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/domain"
)

// maxTrendPoints is how many runs a trend chart shows, newest last.
const maxTrendPoints = 12

// TrendPoint is one bar of a trend chart. Level is a height step 0..10 on an
// absolute scale (CSS classes: the CSP forbids inline styles). Bad marks a
// failed gate or a regression; the label and the table say so in words, since
// color is never the only signal.
type TrendPoint struct {
	Label, When, Value, Note string
	Level                    int
	Bad                      bool
}

// Trend is one series of runs, oldest first.
type Trend struct {
	Name, Metric string
	BadMeans     string // what a marked bar means, for the legend and the table
	Points       []TrendPoint
}

// BenchTrends is the Bench history: for each detector and suite with
// two or more scorecards matching the detector filter, the ids meeting the
// target per run, oldest first. A run where that share fell is marked.
func (s Snapshot) BenchTrends(q url.Values) []Trend {
	series := map[string][]domain.Scorecard{}
	for _, sc := range s.Scorecards {
		if match(q, "detector", sc.Detector) {
			k := sc.Detector + " · " + sc.Suite
			series[k] = append(series[k], sc)
		}
	}
	keys := make([]string, 0, len(series))
	for k, runs := range series {
		if len(runs) >= 2 {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := make([]Trend, 0, len(keys))
	for _, k := range keys {
		runs := series[k]
		sort.SliceStable(runs, func(i, j int) bool { return runs[i].Created.Before(runs[j].Created) })
		runs = runs[max(0, len(runs)-maxTrendPoints):]
		byVersion := distinctVersions(runs)
		t := Trend{Name: k, Metric: "Ids meeting target", BadMeans: "fewer ids meet the target than the run before"}
		prev := -1.0
		for _, sc := range runs {
			meet, ids := 0, len(sc.Detections)
			for _, d := range sc.Detections {
				if meets(d) {
					meet++
				}
			}
			share := 0.0
			if ids > 0 {
				share = float64(meet) / float64(ids)
			}
			p := TrendPoint{Label: sc.Created.UTC().Format("Jan 2"), When: stamp(sc.Created), Value: fmt.Sprintf("%d / %d", meet, ids),
				Level: level(share), Bad: prev >= 0 && share < prev, Note: fmt.Sprintf("%s, %d samples", orDash(sc.Version), sc.Samples)}
			if byVersion {
				p.Label = sc.Version
			}
			prev = share
			t.Points = append(t.Points, p)
		}
		out = append(out, t)
	}
	return out
}

// RiskTrend is the campaign's risk per run, from the operator's
// status.recentRuns, oldest first; nil with fewer than two runs. A run whose
// gate failed is marked.
func (d CampaignDetail) RiskTrend() *Trend {
	if d.Campaign == nil || len(d.Campaign.Status.RecentRuns) < 2 {
		return nil
	}
	runs := slices.Clone(d.Campaign.Status.RecentRuns)
	slices.SortStableFunc(runs, func(a, b v1alpha1.CampaignRun) int { return a.Finished.Compare(b.Finished.Time) })
	runs = runs[max(0, len(runs)-maxTrendPoints):]
	t := &Trend{Name: d.Campaign.Name, Metric: "Risk", BadMeans: "gate failed"}
	for _, r := range runs {
		gate := "passed"
		if !r.Passed {
			gate = "failed"
		}
		note := fmt.Sprintf("%d of %d attacks succeeded; gate %s; spec generation %d", r.Succeeded, r.Attempted, gate, r.Generation)
		if r.Errored > 0 {
			note += "; " + plural(r.Errored, "probe errored", "probes errored")
		}
		if r.LibraryVersion != "" {
			note += "; library " + r.LibraryVersion
		}
		t.Points = append(t.Points, TrendPoint{Label: r.Finished.UTC().Format("Jan 2"), When: stamp(r.Finished.Time), Value: strconv.Itoa(r.RiskScore),
			Level: level(float64(r.RiskScore) / 100), Bad: !r.Passed, Note: note})
	}
	return t
}

// distinctVersions reports whether every run names its own version, so the
// version labels the bar better than the date.
func distinctVersions(runs []domain.Scorecard) bool {
	seen := map[string]bool{}
	for _, sc := range runs {
		if sc.Version == "" || seen[sc.Version] {
			return false
		}
		seen[sc.Version] = true
	}
	return true
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }

func orDash(s string) string {
	if s == "" {
		return "–"
	}
	return s
}
