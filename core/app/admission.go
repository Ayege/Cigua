package app

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Bring your own detector (ADR-0079): a detector Cigua does not admit runs
// at the operator's choice and is labelled; a profile with
// spec.detectors.source: admitted refuses it on every surface. A Scanner or
// Extractor plugin Cigua does not admit is labelled the same way, but no
// profile refuses it (Switched).

// Switched reports whether spec.detectors.source covers a plugin of kind
// ("Detector", "Extractor" or "Scanner"; "" is a detector, built in or a
// plugin). The switch says which detectors decide traffic (ADR-0079,
// decision 9), so it covers detectors only: an Extractor produces text, and
// a Scanner judges files in a scan, which the switch does not reach. This
// is the one place the kinds are told apart: Refusal (coverage, the review,
// `detector: auto`, the console, compliance evidence) and `cigua plugin
// verify` ask it, and the guard refuses only detectors (admittedRefs).
func Switched(kind string) bool { return kind == "" || kind == "Detector" }

// IDBringYourOwn is the posture id of a detector Cigua does not admit.
const IDBringYourOwn domain.DetectionID = "CG-POS-030"

// Undescribed is why an admitted-only profile refuses a plugin that has not
// described itself yet: its build, and so its admission, is not known. A
// surface that does not ask plugins (the console, `cigua coverage` without
// --probe) refuses every plugin for it.
const Undescribed = "it has not described itself, so its build is not known"

// refusal returns why p refuses a detector (version, index reason
// notAdmitted, described: it said what it is), or "" when p lets it decide.
func refusal(p domain.Profile, notAdmitted, version string, described bool) string {
	if !p.AdmittedOnly() {
		return ""
	}
	if why := domain.BringYourOwn(notAdmitted, version); why != "" {
		return why
	}
	if !described {
		return Undescribed
	}
	return ""
}

// Refused says, in the words every surface uses, that a detector is refused.
func Refused(why string) string {
	return "refused: not admitted (" + why + "; spec.detectors.source: admitted)"
}

// admittedRefs splits refs into those p lets decide and those it refuses
// (with why), in order.
func admittedRefs(p domain.Profile, refs []ports.DetectorRef) (kept []ports.DetectorRef, refused []refusedRef) {
	if !p.AdmittedOnly() {
		return refs, nil
	}
	for _, r := range refs {
		if why := refusal(p, r.NotAdmitted, r.Version, len(r.Detections) > 0); why != "" {
			refused = append(refused, refusedRef{ref: r, why: why})
			continue
		}
		kept = append(kept, r)
	}
	return kept, refused
}

type refusedRef struct {
	ref ports.DetectorRef
	why string
}

// refusedGaps are what the refused live detectors leave unchecked in c:
// the ids p enables that a refused detector handling c's direction would
// check and no detector of kept checks there (under pins). Each such
// detector counts as failed, so the route's failure mode applies; a refused
// detector that names no id counts as failed outright, since what it would
// check is not known.
func refusedGaps(cat *domain.Catalog, p domain.Profile, c domain.Content, pins map[domain.DetectionID]string,
	kept []ports.DetectorRef, refused []refusedRef) (gaps []domain.CoverageGap, failed, reasons []string) {
	for _, r := range refused {
		if r.ref.Shadow || !directionsInclude(r.ref.Directions, c.Direction) {
			continue
		}
		if len(r.ref.Detections) == 0 {
			failed = append(failed, r.ref.Name)
			reasons = append(reasons, "detector "+r.ref.Name+" "+Refused(r.why)+"; what it checks is not known, so the failure mode applies")
			continue
		}
		g := domain.CoverageGap{Detector: r.ref.Name}
		for _, id := range r.ref.Detections {
			if !p.Rule(id).Enabled || !appliesTo(cat, id, c.Direction) || checkedBy(kept, pins, id, c.Direction) {
				continue
			}
			g.Unchecked = append(g.Unchecked, id)
		}
		if len(g.Unchecked) == 0 {
			continue
		}
		gaps = append(gaps, g)
		failed = append(failed, r.ref.Name)
		reasons = append(reasons, "detector "+r.ref.Name+" "+Refused(r.why))
	}
	return gaps, failed, reasons
}

// appliesTo reports whether id applies to direction d (an id the catalog
// does not know, or that names no direction, applies to all).
func appliesTo(cat *domain.Catalog, id domain.DetectionID, d domain.Direction) bool {
	if cat == nil {
		return true
	}
	e, ok := cat.Lookup(id)
	return !ok || slices.Contains(entryDirections(e), d)
}

// checkedBy reports whether a live detector of refs checks id in d under
// pins.
func checkedBy(refs []ports.DetectorRef, pins map[domain.DetectionID]string, id domain.DetectionID, d domain.Direction) bool {
	return slices.ContainsFunc(refs, func(r ports.DetectorRef) bool {
		return !r.Shadow && hasID(r.Detections, id) && directionsInclude(r.Directions, d) && counts(pins, id, r.Name)
	})
}

// admittedSources splits sources into those p lets decide and those it
// refuses (Refusal), as admittedRefs does for the guard. A source that is
// not known to answer has not described itself; a scanner is never refused.
func admittedSources(p domain.Profile, srcs []CoverageSource) (kept []CoverageSource, refused []CoverageSource) {
	if !p.AdmittedOnly() {
		return srcs, nil
	}
	for _, s := range srcs {
		if Refusal(p, s) != "" {
			refused = append(refused, s)
			continue
		}
		kept = append(kept, s)
	}
	return kept, refused
}

// Refusal is why p refuses source s ("" when it does not): a
// bring-your-own detector, or, without an answer from the plugin, one whose
// build is not known (spec.detectors.source: admitted). A source the switch
// does not cover (a Scanner plugin, Switched) is never refused.
func Refusal(p domain.Profile, s CoverageSource) string {
	if !Switched(s.Kind) {
		return ""
	}
	return refusal(p, s.NotAdmitted, s.Version, !s.Unverified)
}

// Uncredited is why source s gives no evidence that Cigua stands behind
// ("" when it gives some): a bring-your-own detector or scanner never does,
// whatever the profiles say, and a source one of profiles refuses
// (Refusal) does not either.
// Compliance evidence credits a detection on this rule, as coverage rates
// it (ADR-0079).
func Uncredited(s CoverageSource, profiles []domain.Profile) string {
	if why := s.BringYourOwn(); why != "" {
		return "bring your own: " + why
	}
	for _, p := range profiles {
		if why := Refusal(p, s); why != "" {
			return Refused(why) + " in profile " + p.Name
		}
	}
	return ""
}

// ReviewDetectors returns the CG-POS-030 findings of sources: one for each
// bring-your-own detector (ADR-0079), low, or information when the
// operator acknowledged the choice on its plugins-file entry
// (bringYourOwn). It never blocks: the choice is the operator's.
func ReviewDetectors(sources []CoverageSource) []domain.Finding {
	var out []domain.Finding
	seen := map[string]bool{}
	for _, s := range sources {
		why := s.BringYourOwn()
		if why == "" || seen[s.Name] {
			continue
		}
		seen[s.Name] = true
		f := domain.Finding{DetectionID: IDBringYourOwn, Title: "Detector is bring your own (not admitted by Cigua)",
			Category: domain.CategoryPosture, Severity: domain.SeverityLow, Source: "protection-review",
			Resource: domain.Resource{Kind: "Plugin", Name: s.Name},
			Message: "Plugin " + s.Name + " is bring your own: " + why + ". Cigua does not ship, sign or score it, " +
				"and no Cigua scorecard counts for it; only the operator's own `cigua bench` scorecards for this exact build do",
			Remediation: "use an admitted detector, or record the choice with bringYourOwn: <why> on its plugins-file entry " +
				"(a profile with spec.detectors.source: admitted refuses it whatever is recorded)",
			Attributes: map[string]string{"setting": "plugins[" + s.Name + "].bringYourOwn", "reason": why}}
		if !Switched(s.Kind) {
			f.Remediation = "use an admitted plugin, or record the choice with bringYourOwn: <why> on its plugins-file entry " +
				"(spec.detectors.source covers detectors only, so no profile refuses this " + s.Kind + " plugin)"
		}
		if s.Acknowledged != "" {
			f.Severity = domain.SeverityInfo
			f.Message += "; acknowledged by the operator: " + s.Acknowledged
			f.Attributes["acknowledged"] = s.Acknowledged
		}
		out = append(out, f)
	}
	return out
}

// ReviewAdmitted returns the risks of an admitted-only profile p: each id
// it enables that a refused detector would check and no detector it lets
// decide does (medium). The operator's acknowledgement does not lift the
// refusal.
func ReviewAdmitted(cat *domain.Catalog, p domain.Profile, sources []CoverageSource) []ProtectionRisk {
	kept, refused := admittedSources(p, sources)
	why := map[domain.DetectionID][]string{}
	for _, s := range refused {
		for _, id := range s.IDs {
			if !p.Rule(id).Enabled || slices.ContainsFunc(kept, func(k CoverageSource) bool { return hasID(k.IDs, id) }) {
				continue
			}
			if e, ok := cat.Lookup(id); ok && (e.Category == domain.CategoryPosture || e.Category == domain.CategoryRedTeam) {
				continue
			}
			why[id] = append(why[id], s.Name+" ("+Refusal(p, s)+")")
		}
	}
	var out []ProtectionRisk
	for _, id := range slices.Sorted(maps.Keys(why)) {
		out = append(out, ProtectionRisk{Setting: "spec.detectors.source", Severity: domain.SeverityMedium,
			Message: fmt.Sprintf("%s has no admitted detector: %s refused (spec.detectors.source: admitted), so the failure mode applies to the content it would check",
				id, strings.Join(why[id], ", ")),
			Fix: "deploy an admitted detector for " + string(id) + ", or set spec.detectors.source: any to run the bring-your-own one, labelled"})
	}
	return out
}
