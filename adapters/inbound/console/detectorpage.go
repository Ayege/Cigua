package console

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// The detector pages explain themselves: why an id is below target or not
// measured, and which shadow plugins are candidates to replace a detector
// (ADR-0035), from the coverage row, the scorecards, the quality targets
// and the decision log.

// explainCoverage says why an id has its coverage status: the scorecard
// and suite the status comes from, each metric against its category's
// target, and what is missing when nothing measures it; for a detector
// Cigua does not admit, that it is bring your own, and for one the profile
// refuses, why (ADR-0079).
func explainCoverage(d DetectorDetail, t domain.QualityTarget, snap Snapshot) []string {
	r := d.Row
	switch {
	case r.Status == StatusDeterministic:
		return []string{"Enforced by a rule (" + r.Detector + "), not a model's guess, so it needs no detector score."}
	case r.Refused:
		why := []string{fmt.Sprintf("Not checked: the default profile refuses %s, %s.", r.Detector, strings.TrimPrefix(r.Reason, "refused: ")),
			"The guard sends a refused detector no traffic, so the failure mode applies to what it would check. Deploy an admitted detector for this id, or set spec.detectors.source: any to run this one, labelled."}
		if strings.Contains(r.Reason, app.Undescribed) {
			why = append(why, "The console does not ask a plugin to describe itself, so it cannot see which build runs and refuses it, as cigua coverage does without --probe.")
		}
		return why
	}
	why := explainStatus(d, t, snap)
	if r.BringYourOwn != "" {
		why = append(why, fmt.Sprintf("%s is bring your own (%s): Cigua does not ship, sign or score it, and only a scorecard of its exact build counts, so its numbers are the operator's to stand behind (ADR-0079).",
			detectorName(r.Detector), r.BringYourOwn))
	}
	return why
}

// explainStatus is explainCoverage for a status a detector gives.
func explainStatus(d DetectorDetail, t domain.QualityTarget, snap Snapshot) []string {
	r := d.Row
	var why []string
	switch r.Status {
	case StatusMeets:
		why = append(why, fmt.Sprintf("Meets its target with %s on %s: F1 %s, recall %s, false-positive rate %s.",
			r.Detector, r.Suite, pct(r.F1), pct(r.Recall), pct(r.FPR)))
	case StatusBelow:
		for _, s := range d.Scores {
			if s.NoPositives && s.Detector == r.Detector && s.Suite == r.Suite {
				return unmeasured(d, snap) // the suite has no attack sample: recall 0 is no measurement
			}
		}
		got := misses(t, domain.DetectionScore{F1: r.F1, Recall: r.Recall, FPR: r.FPR})
		// The rate of an attack-only suite comes from another one, which
		// the reason names.
		borrowed := slices.ContainsFunc(d.Scores, func(s ScoreRow) bool {
			return s.NoNegatives && s.Suite == r.Suite && s.Detector == r.Detector
		})
		if len(got) == 0 || borrowed { // the numbers meet it: another version's scorecard, or a direction nothing handles
			why = append(why, fmt.Sprintf("Below its target with %s on %s: %s.", r.Detector, r.Suite, r.Reason))
			break
		}
		why = append(why, fmt.Sprintf("Below its target with its best scorecard, %s on %s: %s.", r.Detector, r.Suite, strings.Join(got, "; ")))
		for _, s := range d.Scores {
			if s.Meets {
				why = append(why, fmt.Sprintf("%s on %s meets the target, but the status uses the scorecard of the version that runs, as cigua coverage does.", s.Detector, s.Suite))
				break
			}
		}
	default:
		switch { // the scorecards below may be of detectors that do not run
		case r.Reason != "" && !strings.HasPrefix(r.Reason, "no Bench scorecard"):
			why = append(why, "Not measured for what runs: "+r.Reason+".")
		case len(d.Scores) > 0:
			why = append(why, "Not measured for what runs: no scorecard of a detector that runs scores this id.")
		}
		why = append(why, unmeasured(d, snap)...)
	}
	if r.Status == StatusMeets || r.Status == StatusBelow {
		why = append(why, internalOnly(d.Scores)...)
	}
	return why
}

// unmeasured says why nothing measures an id: scorecards without an attack
// sample for it, or no scorecard at all, and which plugins report it.
func unmeasured(d DetectorDetail, snap Snapshot) []string {
	var why, empty []string
	for _, s := range d.Scores {
		if s.NoPositives {
			empty = append(empty, s.Detector+" on "+s.Suite)
		}
	}
	id := string(d.Entry.ID)
	if len(empty) > 0 {
		why = append(why, fmt.Sprintf("Scored by %s, but no suite has an attack sample labeled %s, so recall and F1 are undefined. Add labeled attack samples to a suite, then run cigua bench run.",
			strings.Join(empty, ", "), id))
	} else if len(d.Scores) == 0 {
		why = append(why, "No Bench scorecard scores this detection, so it does not count as covered until one does. Run cigua bench run to measure it.")
	}
	var plugins []string
	for _, p := range snap.Plugins {
		if !p.Spec.Shadow && slices.Contains(p.Status.DetectionIDs, id) {
			plugins = append(plugins, p.Name)
		}
	}
	if len(plugins) > 0 {
		why = append(why, "Reported by plugin "+strings.Join(plugins, ", ")+"; no scorecard measures it for this id yet.")
	}
	return why
}

// internalOnly notes an id measured only on suites Cigua wrote itself
// (internalSuites in catalog/targets.yaml): a weaker claim than an
// external suite (ADR-0018).
func internalOnly(scores []ScoreRow) []string {
	var internal []string
	for _, s := range scores {
		switch {
		case s.NoPositives:
		case !s.Internal:
			return nil
		case !slices.Contains(internal, s.Suite):
			internal = append(internal, s.Suite)
		}
	}
	if len(internal) == 0 {
		return nil
	}
	return []string{"Measured only on suites Cigua wrote itself (" + strings.Join(internal, ", ") + "); no external suite measures this detection yet."}
}

// ShadowRow is a shadow plugin (ADR-0035): the live detector it is a
// candidate for, the share of inspections it sees and how often it
// disagreed with the live decision in the decision log.
type ShadowRow struct {
	Name, Replaces string
	Percent        int  // share of inspections it sees
	Disagreements  int  // in the last shadowWindow
	Counted        bool // the findings store answered
	Href           string
}

// shadowWindow is how far back the shadow views count disagreements.
const shadowWindow = "7d"

// shadowRows lists the shadow plugins (those reporting id, when id is set)
// with their disagreements. Each plugin is counted with its own query: a
// facet keeps only the top values.
func (s *Server) shadowRows(ctx context.Context, snap Snapshot, id string) []ShadowRow {
	var rows []ShadowRow
	for _, p := range snap.Plugins {
		if !p.Spec.Shadow || id != "" && !slices.Contains(p.Status.DetectionIDs, id) {
			continue
		}
		q := "kind:" + string(domain.KindShadowDisagreement) + " detector:" + quoteTerm(p.Name) + " since:" + shadowWindow
		row := ShadowRow{Name: p.Name, Replaces: p.Spec.Replaces, Percent: p.Spec.ShadowPercent, Href: "/activity" + qset(url.Values{}, "q", q)}
		if row.Percent == 0 {
			row.Percent = 100 // the default: every inspection
		}
		if fs, err := s.Data.Facets(ctx, Search{Collection: collDecisions, Query: q}, []string{"kind"}); err == nil {
			row.Counted = true
			for _, c := range fs["kind"] {
				row.Disagreements += c.Count
			}
		}
		rows = append(rows, row)
	}
	return rows
}

// PluginsPage is the plugins page: the plugin list and its shadow plugins.
type PluginsPage struct {
	PluginsView
	Shadows []ShadowRow
}

func (s *Server) pluginsWithShadows(r *http.Request, snap *Snapshot, u user) any {
	v, _ := s.pluginsPage(r, snap, u).(PluginsView)
	return PluginsPage{PluginsView: v, Shadows: s.shadowRows(r.Context(), *snap, "")}
}
