package app

import (
	"fmt"
	"slices"
	"strings"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Coverage gaps (ADR-0046, SEC-26): a detector can answer and still not
// cover the content. It lists the ids it evaluated (checked_ids; a declared
// id missing from the list was not evaluated), and it reports the parts
// of the content it skipped (uninspected: sampling, truncation, a size
// limit). Neither is a clean result: the route's failure mode applies, as
// for a failed call, and what the detector did find still counts, because
// it can only make the verdict stricter.
//
// A gap is about ids. When other detectors checked them on the whole content,
// something did look, and the failure mode does not apply; the verdict still
// names the detector that did not.

// normalizedCopy prefixes the reason of a gap on the normalized copy.
const normalizedCopy = "normalized copy: "

// maxGapReason bounds a plugin's reason where it enters a verdict.
const maxGapReason = 512

// maxGapRanges is how many skipped ranges a reason lists before "and N more".
const maxGapRanges = 3

// coverageGap returns what r did not cover that p needs: the enabled ids
// the detector did not evaluate (but not those pinned to another detector)
// and every part of the content it skipped.
func coverageGap(p domain.Profile, pins map[domain.DetectionID]string, name string, r ports.DetectResult) (domain.CoverageGap, bool) {
	g := domain.CoverageGap{Detector: name}
	for _, id := range r.Unchecked {
		if p.Rule(id).Enabled && counts(pins, id, name) {
			g.Unchecked = append(g.Unchecked, id)
		}
	}
	g.Uninspected = r.Uninspected
	return g, len(g.Unchecked) > 0 || len(g.Uninspected) > 0
}

// checkedIDs are the detectors that checked each id on the whole content: they
// answered in time, skipped nothing, and say that they evaluated the id. A
// finding says nothing about that, whatever its score.
func checkedIDs(pins map[domain.DetectionID]string, outcomes []detectorOutcome) map[domain.DetectionID][]string {
	by := map[domain.DetectionID][]string{}
	for _, o := range outcomes {
		if o.err != nil || len(o.result.Uninspected) > 0 {
			continue
		}
		for _, id := range o.result.Checked {
			if counts(pins, id, o.name) && !slices.Contains(o.result.Unchecked, id) {
				by[id] = append(by[id], o.name)
			}
		}
	}
	return by
}

// split separates g, a gap of a detector that answered r, into what other
// detectors did not check either and what they did. A part it skipped is a gap
// for each of its enabled ids. An id that needs a quorum is covered when enough
// detectors for it are left: with fewer, it could no longer fire.
func (g *gapCover) split(gap domain.CoverageGap, r ports.DetectResult) []domain.CoverageGap {
	open := domain.CoverageGap{Detector: gap.Detector}
	covered := open
	for _, id := range gap.Unchecked {
		if g.covers(id) {
			covered.Unchecked = append(covered.Unchecked, id)
			covered.CoveredBy = append(covered.CoveredBy, g.by[id]...)
		} else {
			open.Unchecked = append(open.Unchecked, id)
		}
	}
	if len(gap.Uninspected) > 0 {
		var by []string
		all := false
		for _, id := range unionIDs(r.Checked, r.Unchecked) {
			if !g.profile.Rule(id).Enabled || !counts(g.pins, id, gap.Detector) {
				continue
			}
			if all = g.covers(id); !all {
				break
			}
			by = append(by, g.by[id]...)
		}
		if all {
			covered.Uninspected, covered.CoveredBy = gap.Uninspected, append(covered.CoveredBy, by...)
		} else {
			open.Uninspected = gap.Uninspected
		}
	}
	slices.Sort(covered.CoveredBy)
	covered.CoveredBy = slices.Compact(covered.CoveredBy)
	return slices.DeleteFunc([]domain.CoverageGap{open, covered}, func(c domain.CoverageGap) bool {
		return len(c.Unchecked) == 0 && len(c.Uninspected) == 0
	})
}

// gapCover answers whether the detectors of one inspection leave an id covered.
type gapCover struct {
	profile domain.Profile
	pins    map[domain.DetectionID]string
	by      map[domain.DetectionID][]string // checkedIDs
}

func (g *gapCover) covers(id domain.DetectionID) bool {
	return len(g.by[id]) >= max(1, g.profile.Rule(id).MinDetectors)
}

// gapReasons explains gaps in a verdict, one reason per detector and kind.
func gapReasons(gaps []domain.CoverageGap) []string {
	var out []string
	for _, g := range gaps {
		by := strings.Join(g.CoveredBy, ", ")
		if len(g.Unchecked) > 0 {
			ids := make([]string, len(g.Unchecked))
			for i, id := range g.Unchecked {
				ids[i] = string(id)
			}
			effect := "the failure mode applies"
			if by != "" {
				effect = by + " did, so the failure mode does not apply"
			}
			out = append(out, fmt.Sprintf("detector %s did not check %s; %s", g.Detector, strings.Join(ids, ", "), effect))
		}
		if len(g.Uninspected) == 0 {
			continue
		}
		var parts []string
		for i, u := range g.Uninspected {
			if i == maxGapRanges {
				parts = append(parts, fmt.Sprintf("and %d more", len(g.Uninspected)-maxGapRanges))
				break
			}
			part := fmt.Sprintf("bytes %d-%d", u.Span.Start, u.Span.End)
			if u.Reason != "" {
				part += " (" + domain.CapFieldN(u.Reason, maxGapReason) + ")"
			}
			parts = append(parts, part)
		}
		effect := "not inspected is never clean, the failure mode applies"
		if by != "" {
			effect = by + " checked the same ids on the whole text, so the failure mode does not apply"
		}
		out = append(out, fmt.Sprintf("detector %s did not inspect %s; %s", g.Detector, strings.Join(parts, ", "), effect))
	}
	return out
}

// unionIDs returns the sorted ids in a or b, each once.
func unionIDs(a, b []domain.DetectionID) []domain.DetectionID {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	out := slices.Concat(a, b)
	slices.Sort(out)
	return slices.Compact(out)
}

// commonIDs returns the ids of a that are in b too.
func commonIDs(a, b []domain.DetectionID) []domain.DetectionID {
	var out []domain.DetectionID
	for _, id := range a {
		if slices.Contains(b, id) {
			out = append(out, id)
		}
	}
	return out
}

// shiftUninspected moves offsets into a window to offsets into the body.
func shiftUninspected(us []domain.Uninspected, by int) []domain.Uninspected {
	out := make([]domain.Uninspected, len(us))
	for i, u := range us {
		u.Span.Start += by
		u.Span.End += by
		out[i] = u
	}
	return out
}
