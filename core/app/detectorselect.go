package app

import (
	"maps"
	"slices"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// SelectDetectors resolves `detector: auto` (B260): each rule of in.Profile
// that asks for it is pinned to the source with the best Bench evidence for
// its id (better, as coverage ranks them) among those that implement the id
// and have a scorecard for it whose p95 latency fits the profile's
// per-detector timeout. Unmeasured sources do not qualify: their latency is
// unknown. When none qualifies the rule stays auto, and every detector that
// reports the id counts, as without the field. The profile passed in is not
// changed.
func SelectDetectors(in CoverageInput) domain.Profile {
	p := in.Profile
	budget := detectorTimeout(p)
	resolved := false
	for _, id := range slices.Sorted(maps.Keys(p.Detections)) {
		rule := p.Detections[id]
		if rule.Detector != domain.DetectorAuto {
			continue
		}
		e, ok := in.Catalog.Lookup(id)
		if !ok {
			continue
		}
		var best *CoverageRow
		for _, src := range in.Sources {
			if !hasID(src.IDs, id) {
				continue
			}
			row, sc := evidence(in, e, src)
			if sc == nil || sc.P95 > budget || best != nil && !better(row, *best) {
				continue
			}
			best = &row
		}
		if best == nil {
			continue
		}
		if !resolved {
			p.Detections, resolved = maps.Clone(p.Detections), true
		}
		rule.Detector = best.Detector
		p.Detections[id] = rule
	}
	return p
}

// DetectorSources are the live detectors of refs (shadows never decide,
// ADR-0035) as coverage sources.
func DetectorSources(refs []ports.DetectorRef) []CoverageSource {
	var out []CoverageSource
	for _, r := range refs {
		if !r.Shadow {
			out = append(out, CoverageSource{Name: r.Name, Version: r.Version, IDs: r.Detections})
		}
	}
	return out
}

// defaultDetectorTimeout is the per-detector deadline of a profile that
// sets none.
const defaultDetectorTimeout = 200 * time.Millisecond

// detectorTimeout is p's per-detector deadline.
func detectorTimeout(p domain.Profile) time.Duration {
	if p.DetectorTimeout > 0 {
		return p.DetectorTimeout
	}
	return defaultDetectorTimeout
}

// pinned returns the detector each id of p is pinned to (a rule's Detector,
// as SelectDetectors resolves it) for content in direction d. A pin holds
// only when its detector is live, implements the id and handles d;
// otherwise every detector counts for the id, as without a pin, so a
// selection never leaves a direction unchecked.
func pinned(p domain.Profile, refs []ports.DetectorRef, d domain.Direction) map[domain.DetectionID]string {
	var pins map[domain.DetectionID]string
	for id, rule := range p.Detections {
		pin := rule.Pin()
		if pin == "" || !rule.Enabled {
			continue
		}
		if slices.ContainsFunc(refs, func(r ports.DetectorRef) bool {
			return r.Name == pin && !r.Shadow && hasID(r.Detections, id) && directionsInclude(r.Directions, d)
		}) {
			if pins == nil {
				pins = map[domain.DetectionID]string{}
			}
			pins[id] = pin
		}
	}
	return pins
}

// counts reports whether detector's result for id counts under pins: the id
// is not pinned, or pinned to detector.
func counts(pins map[domain.DetectionID]string, id domain.DetectionID, detector string) bool {
	pin := pins[id]
	return pin == "" || pin == detector
}
