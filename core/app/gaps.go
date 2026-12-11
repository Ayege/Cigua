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
// id missing from the list was not evaluated, B43), and it reports the parts
// of the content it skipped (uninspected: sampling, truncation, a size
// limit). Neither is a clean result: the route's failure mode applies, as
// for a failed call, and what the detector did find still counts, because
// it can only make the verdict stricter.

// normalizedCopy prefixes the reason of a gap on the normalized copy (B223).
const normalizedCopy = "normalized copy: "

// maxGapReason bounds a plugin's reason where it enters a verdict.
const maxGapReason = 512

// maxGapRanges is how many skipped ranges a reason lists before "and N more".
const maxGapRanges = 3

// coverageGap returns what r did not cover that p needs: the enabled ids
// the detector did not evaluate (but not those pinned to another detector,
// B260) and every part of the content it skipped.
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

// gapReasons explains gaps in a verdict, one reason per detector and kind.
func gapReasons(gaps []domain.CoverageGap) []string {
	var out []string
	for _, g := range gaps {
		if len(g.Unchecked) > 0 {
			ids := make([]string, len(g.Unchecked))
			for i, id := range g.Unchecked {
				ids[i] = string(id)
			}
			out = append(out, fmt.Sprintf("detector %s did not check %s; the failure mode applies", g.Detector, strings.Join(ids, ", ")))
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
		out = append(out, fmt.Sprintf("detector %s did not inspect %s; not inspected is never clean, the failure mode applies", g.Detector, strings.Join(parts, ", ")))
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
