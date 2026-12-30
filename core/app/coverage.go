package app

import (
	"fmt"
	"slices"
	"strings"

	"github.com/ayege/cigua/core/domain"
)

// Coverage honesty (ADR-0018): for every detection id a profile enables, say
// whether a deterministic control applies, whether a detector covers it at
// or above target (measured by Bench), whether it is below target, or
// whether nothing covers it. Nothing is shown as protected without evidence.

// Coverage statuses.
const (
	CovDeterministic = "deterministic"
	CovCovered       = "covered"
	// CovConfigured is evidence at or above target for a plugin that is
	// configured but not known to answer: it is not coverage until
	// something shows the plugin runs.
	CovConfigured  = "configured"
	CovBelowTarget = "below-target"
	CovNotCovered  = "not-covered"
)

// Posture ids for coverage gaps.
const (
	IDDetectionOnly  domain.DetectionID = "CG-POS-020" // critical id relies on detection only
	IDNotCovered     domain.DetectionID = "CG-POS-021" // enabled id not covered or below target
	IDUnsignedPolicy domain.DetectionID = "CG-POS-027" // policy directory runs without a verified signature
)

// UnsignedPolicyFinding is the coverage gap of a policy directory that runs
// without a verified signature (--allow-unsigned-policy, ADR-0045): its
// rules decide, and nothing shows they are the reviewed ones (T5). why says
// what is missing.
func UnsignedPolicyFinding(dir, why string) domain.Finding {
	return domain.Finding{DetectionID: IDUnsignedPolicy, Title: "Policy directory runs without a verified signature",
		Category: domain.CategoryPosture, Severity: domain.SeverityHigh, Source: "policy-loader",
		Resource: domain.Resource{Kind: "policy-directory", Name: dir},
		Message:  "policy directory " + dir + " runs without a verified signature (" + why + "; --allow-unsigned-policy)",
		Remediation: "sign the directory with `cigua policy sign`, configure the trusted key (--policy-key, chart guard.policyBundle) " +
			"and remove --allow-unsigned-policy"}
}

// CoverageSource is something that can produce a detection id: a detector
// plugin, a built-in rule or a scanner, with the version that runs.
type CoverageSource struct {
	Name, Version string
	IDs           []domain.DetectionID
	// Directions are the directions it handles; empty means all (or not
	// known). A detector is rated only for the directions it handles.
	Directions []domain.Direction
	// Unverified marks a plugin that is configured but not known to answer
	// (it was not asked, or did not reply): its evidence is rated as
	// configured only, never as covered.
	Unverified bool
	// ReportsFrom is the lowest score the detector reports at, whatever the
	// guard asks, or 0 when it reports every score, is not known to report
	// from a floor, or lowers its floor to the guard's `report_floor`
	// attribute.
	ReportsFrom float64
	// NotAdmitted is why the plugin index does not admit the source (not
	// listed, or not reference; ADR-0079), "" when it does or for a
	// built-in.
	NotAdmitted string
	// Acknowledged is the operator's recorded reason for running a
	// bring-your-own detector (bringYourOwn on its plugins-file entry).
	Acknowledged string
	// Kind is the plugin's kind: "Scanner" for a Scanner plugin; "" or
	// "Detector" for a detector, built in or a plugin. Only a detector is
	// under spec.detectors.source (Switched).
	Kind string
}

// BringYourOwn returns why s is a bring-your-own detector, or "" when
// Cigua admits it (domain.BringYourOwn).
func (s CoverageSource) BringYourOwn() string { return domain.BringYourOwn(s.NotAdmitted, s.Version) }

// CoverageInput is everything the report is computed from.
type CoverageInput struct {
	Catalog *domain.Catalog
	Profile domain.Profile
	Sources []CoverageSource
	// Scorecards are Bench results: those of the running version decide, or
	// the newest release when the version is unknown or none matches.
	Scorecards []domain.Scorecard
	Targets    domain.QualityTargets
	// Deterministic maps ids to the deterministic control that decides them
	// ("policy", "flow", "admission", "posture", ...).
	Deterministic map[domain.DetectionID]string
	// Unresolved marks ids that cannot be covered as configured, with why
	// (for example image injection without an OCR extractor).
	Unresolved map[domain.DetectionID]string
}

// CoverageRow is one detection id in the report.
type CoverageRow struct {
	ID       domain.DetectionID
	Severity domain.Severity
	Status   string
	Control  string // deterministic control, when Status is deterministic
	// Detector evidence (best source for the id).
	Detector, Version, Suite string
	F1, Recall, FPR          float64
	// NoRecall (and F1) and NoFPR mark rates no scorecard measured: no
	// attack sample, or no benign sample.
	NoRecall, NoFPR bool
	InternalOnly    bool // measured only on Cigua's own suites
	Stale           bool // scorecard for another version than the one running
	// BringYourOwn is why the rated detector is bring your own (ADR-0079),
	// "" when Cigua admits it. Its numbers, if any, are the operator's.
	BringYourOwn string
	// Refused marks a row whose only detectors the profile refuses
	// (spec.detectors.source: admitted): Detector names the first of
	// them and Reason says why.
	Refused bool
	Reason  string
}

// CoverageReport is the result.
type CoverageReport struct {
	Rows     []CoverageRow
	Findings []domain.Finding // CG-POS-020 / CG-POS-021
}

// Counts returns the number of rows per status.
func (r CoverageReport) Counts() map[string]int {
	m := map[string]int{}
	for _, row := range r.Rows {
		m[row.Status]++
	}
	return m
}

// ComputeCoverage builds the report. An id with `detector: auto` is rated
// on the source SelectDetectors picks for it, as the guard runs it,
// and every id is rated per direction it applies to, on the sources that
// handle that direction, as the guard counts them.
func ComputeCoverage(in CoverageInput) CoverageReport {
	in.Profile = SelectDetectors(in)
	var refused []CoverageSource
	in.Sources, refused = admittedSources(in.Profile, in.Sources)
	var rep CoverageReport
	for _, e := range in.Catalog.All() {
		if !in.Profile.Rule(e.ID).Enabled || e.Category == domain.CategoryPosture || e.Category == domain.CategoryRedTeam {
			continue
		}
		row := CoverageRow{ID: e.ID, Severity: e.DefaultSeverity}
		best, found := ratePerDirection(in, e)
		switch {
		case in.Deterministic[e.ID] != "":
			row.Status, row.Control = CovDeterministic, in.Deterministic[e.ID]
		case in.Unresolved[e.ID] != "":
			row.Status, row.Reason = CovNotCovered, in.Unresolved[e.ID]
		case !found:
			row.Status, row.Reason = CovNotCovered, "no detector or scanner for this id"
			if slices.ContainsFunc(in.Sources, func(s CoverageSource) bool { return hasID(s.IDs, e.ID) }) {
				row.Reason = "no detector handles " + joinDirections(entryDirections(e))
			}
			for _, s := range refused {
				if hasID(s.IDs, e.ID) {
					row.Detector, row.Version, row.BringYourOwn, row.Refused = s.Name, s.Version, s.BringYourOwn(), true
					row.Reason = Refused(Refusal(in.Profile, s))
					break
				}
			}
		default:
			row = best
			row.Severity = e.DefaultSeverity
		}
		if row.Status == CovDeterministic && found {
			// Detection still adds signal; keep its numbers visible.
			row.Detector, row.Version, row.Suite, row.F1, row.Recall, row.FPR = best.Detector, best.Version, best.Suite, best.F1, best.Recall, best.FPR
			row.NoRecall, row.NoFPR = best.NoRecall, best.NoFPR
		}
		rep.Rows = append(rep.Rows, row)
		rep.Findings = append(rep.Findings, coverageFindings(row)...)
	}
	return rep
}

// entryDirections are the directions an id applies to: the catalog's, or
// all four when it names none.
func entryDirections(e domain.CatalogEntry) []domain.Direction {
	if len(e.Directions) > 0 {
		return e.Directions
	}
	return domain.Directions()
}

// ratePerDirection rates e in each direction it applies to, on what the
// guard counts there (bestEvidence), and returns the weakest rating: a claim
// must hold in every direction. A direction no source handles makes the id
// at most below target, and says which. found is false when no source
// implements the id in any direction.
func ratePerDirection(in CoverageInput, e domain.CatalogEntry) (CoverageRow, bool) {
	var worst CoverageRow
	var missing, rated []string
	detectors := map[string]bool{}
	found := false
	for _, d := range entryDirections(e) {
		row, ok := bestEvidence(in, e, d, nil)
		if !ok {
			missing = append(missing, string(d))
			continue
		}
		rated = append(rated, string(d)+" on "+row.Detector)
		detectors[row.Detector] = true
		if !found || better(worst, row) { // row is the weaker evidence
			worst, found = row, true
		}
	}
	if !found {
		return worst, false
	}
	if len(detectors) > 1 { // directions fall back to other detectors: say so
		worst.Reason = joinReason(worst.Reason, "rated per direction: "+strings.Join(rated, ", "))
	}
	if len(missing) > 0 {
		if worst.Status == CovCovered || worst.Status == CovConfigured {
			worst.Status = CovBelowTarget
		}
		worst.Reason = joinReason(worst.Reason, "no detector handles "+strings.Join(missing, ", "))
	}
	return worst, true
}

// joinDirections lists directions for a message.
func joinDirections(ds []domain.Direction) string {
	names := make([]string, len(ds))
	for i, d := range ds {
		names[i] = string(d)
	}
	return strings.Join(names, ", ")
}

// joinReason appends note to reason.
func joinReason(reason, note string) string {
	if reason == "" {
		return note
	}
	if note == "" {
		return reason
	}
	return reason + "; " + note
}

// bestEvidence picks the source with the best evidence for an id (better;
// the first of equals) among those that implement it and handle direction d
// ("" for any), and whose scorecard passes qualifies (nil passes every
// source). When the profile pins the id to a source that implements it and
// handles d, only that source counts; otherwise every one does, as the guard
// counts them (pinned).
func bestEvidence(in CoverageInput, e domain.CatalogEntry, d domain.Direction, qualifies func(CoverageSource, *domain.Scorecard) bool) (best CoverageRow, found bool) {
	pin := in.Profile.Rule(e.ID).Pin()
	if pin != "" && !slices.ContainsFunc(in.Sources, func(s CoverageSource) bool { return s.serves(e.ID, d) && s.Name == pin }) {
		pin = ""
	}
	for _, src := range in.Sources {
		if !src.serves(e.ID, d) || pin != "" && pin != src.Name {
			continue
		}
		row, sc := evidence(in, e, src)
		if qualifies != nil && !qualifies(src, sc) || found && !better(row, best) {
			continue
		}
		best, found = row, true
	}
	return best, found
}

// serves reports whether src implements id and handles direction d (any
// direction when d is empty).
func (s CoverageSource) serves(id domain.DetectionID, d domain.Direction) bool {
	return hasID(s.IDs, id) && (d == "" || directionsInclude(s.Directions, d))
}

// evidence is the Bench evidence of src for an id it implements, with the
// scorecard it comes from (nil when unmeasured).
func evidence(in CoverageInput, e domain.CatalogEntry, src CoverageSource) (CoverageRow, *domain.Scorecard) {
	target := in.Targets.For(e.Category)
	row := CoverageRow{ID: e.ID, Detector: src.Name, Version: src.Version, Status: CovBelowTarget, Reason: "no Bench scorecard (unmeasured)"}
	// A bring-your-own detector (ADR-0079) counts only a scorecard of its
	// exact build: Cigua ships scorecards only for what it admits, so such a
	// scorecard is the operator's own Bench run.
	byo := src.BringYourOwn()
	if byo != "" {
		row.BringYourOwn = byo
		row.Reason = "bring your own: no scorecard for this exact build (Cigua scores only what it admits; measure it with `cigua bench`)"
	}
	// A suite of benign rows only measures false alarms and nothing else
	// (its recall and F1 are not numbers), so it is the evidence only where
	// no suite has an attack sample; over the target it makes the id below
	// target beside any other evidence. A suite of attacks only is the other
	// half: its false-positive rate comes from rates, a suite that has
	// benign rows, and without one the id is not covered.
	var sc, alarms, benignOnly, rates *domain.Scorecard
	for i := range in.Scorecards {
		s := &in.Scorecards[i]
		if s.Detector != src.Name || byo != "" && (src.Version == "" || s.Version != src.Version) {
			continue
		}
		d, ok := s.Score(e.ID)
		if !ok {
			continue
		}
		if !staleFor(src.Version, s.Version) && d.FP+d.TN > 0 && (rates == nil || preferRates(*s, *rates, in.Targets, e.ID)) {
			rates = s
		}
		if d.BenignOnly() {
			if benignOnly == nil || preferCard(*s, *benignOnly, src.Version, in.Targets, e.ID, target) {
				benignOnly = s
			}
			if !staleFor(src.Version, s.Version) && d.FPR > target.MaxFPR && (alarms == nil || louder(*s, *alarms, e.ID)) {
				alarms = s
			}
			continue
		}
		if sc == nil || preferCard(*s, *sc, src.Version, in.Targets, e.ID, target) {
			sc = s
		}
	}
	if sc == nil {
		sc = benignOnly
		if alarms != nil {
			sc = alarms
		}
	} else if alarms != nil && !unversioned(alarms.Version) && !unversioned(sc.Version) &&
		domain.CompareVersions(alarms.Version, sc.Version) < 0 {
		alarms = nil // version unknown: the newest release decides here too
	}
	if rates != nil && sc != nil && !unversioned(rates.Version) && !unversioned(sc.Version) &&
		domain.CompareVersions(rates.Version, sc.Version) < 0 {
		rates = nil
	}
	var over string
	if alarms != nil {
		d, _ := alarms.Score(e.ID)
		over = fmt.Sprintf("false alarms on %s (benign samples only): FPR %.1f%%, target at most %.1f%%", alarms.Suite, 100*d.FPR, 100*target.MaxFPR)
	}
	if sc == nil {
		return row, nil
	}
	d, _ := sc.Score(e.ID)
	external := !in.Targets.Internal[sc.Suite]
	row.Suite, row.F1, row.Recall, row.FPR, row.InternalOnly = sc.Suite, d.F1, d.Recall, d.FPR, !external
	row.Stale = staleFor(src.Version, sc.Version)
	switch {
	case row.Stale:
		row.Reason = "scorecard is for version " + sc.Version + ", " + src.Version + " runs"
	case target.Met(d):
		row.Status, row.Reason = CovCovered, ""
		if !external {
			row.Reason = "measured on internal suites only"
		}
		if src.Unverified {
			row.Status = CovConfigured
			row.Reason = joinReason("plugin not verified to answer", row.Reason)
		}
	case d.BenignOnly():
		row.Reason = "no scorecard has an attack sample: " + sc.Suite + " measures false alarms only"
	default:
		row.Reason = "below target on " + sc.Suite
	}
	row.NoRecall = d.BenignOnly()
	if d.AttackOnly() {
		rated := row.Status == CovCovered || row.Status == CovConfigured
		if rates == nil {
			row.NoFPR = true
			if rated {
				row.Status = CovBelowTarget
			}
			row.Reason = joinReason(row.Reason, "false alarms not measured: no scorecard has a benign sample")
		} else {
			x, _ := rates.Score(e.ID)
			row.FPR = x.FPR
			if rated && x.FPR > target.MaxFPR {
				row.Status = CovBelowTarget
			}
			if alarms == nil || alarms.Suite != rates.Suite {
				row.Reason = joinReason(row.Reason, fmt.Sprintf("false alarms measured on %s: FPR %.1f%%, target at most %.1f%%", rates.Suite, 100*x.FPR, 100*target.MaxFPR))
			}
		}
	}
	if over != "" {
		row.Status = CovBelowTarget
		row.Reason = joinReason(row.Reason, over)
	}
	if byo != "" {
		row.Reason = joinReason(row.Reason, "scorecard of this exact build; Cigua does not admit the detector, so the numbers are the operator's to stand behind")
	}
	return row, sc
}

// statusRank orders the ratings of a detector: covered, then configured only
// (evidence of a plugin not known to answer), then the rest.
func statusRank(status string) int {
	switch status {
	case CovCovered:
		return 2
	case CovConfigured:
		return 1
	}
	return 0
}

// better reports whether row a is better evidence than b: covered beats
// configured only beats below target, measured beats unmeasured; then external suites beat
// internal ones, then higher F1.
func better(a, b CoverageRow) bool {
	if ra, rb := statusRank(a.Status), statusRank(b.Status); ra != rb {
		return ra > rb
	}
	if (a.Suite != "") != (b.Suite != "") {
		return a.Suite != "" // measured beats unmeasured
	}
	if a.InternalOnly != b.InternalOnly {
		return !a.InternalOnly
	}
	return a.F1 > b.F1
}

// louder reports whether the false alarms of a say more about id than those
// of b: the newer release, then the higher rate, then the suite's name so
// that the order of the files does not decide.
func louder(a, b domain.Scorecard, id domain.DetectionID) bool {
	if !unversioned(a.Version) && !unversioned(b.Version) {
		if c := domain.CompareVersions(a.Version, b.Version); c != 0 {
			return c > 0
		}
	}
	x, _ := a.Score(id)
	y, _ := b.Score(id)
	if x.FPR != y.FPR {
		return x.FPR > y.FPR
	}
	return a.Suite < b.Suite
}

// preferRates reports whether the false-positive rate of a stands for id
// before that of b: an external suite's, then the louder one.
func preferRates(a, b domain.Scorecard, targets domain.QualityTargets, id domain.DetectionID) bool {
	if ea, eb := !targets.Internal[a.Suite], !targets.Internal[b.Suite]; ea != eb {
		return ea
	}
	return louder(a, b, id)
}

// preferCard reports whether scorecard a is better evidence than b for id on
// a source that runs version running: a scorecard that is not stale first;
// then one that names a release over an unversioned one, so an unversioned
// scorecard has one place in the order and the pick does not depend on file
// order; then the newer release (current scorecards share one
// release, so this decides only when the running version is unknown or both
// are stale); then external suites; then the worse one (the claim
// must hold on every external suite).
func preferCard(a, b domain.Scorecard, running string, targets domain.QualityTargets, id domain.DetectionID, target domain.QualityTarget) bool {
	if ca, cb := !staleFor(running, a.Version), !staleFor(running, b.Version); ca != cb {
		return ca
	}
	ua, ub := unversioned(a.Version), unversioned(b.Version)
	if ua != ub {
		return ub
	}
	if !ua {
		if c := domain.CompareVersions(a.Version, b.Version); c != 0 {
			return c > 0
		}
	}
	if ea, eb := !targets.Internal[a.Suite], !targets.Internal[b.Suite]; ea != eb {
		return ea
	}
	return worse(a, b, id, target)
}

// staleFor reports whether a scorecard of version card does not describe the
// running version (an unknown running version and unversioned scorecards
// match any).
func staleFor(running, card string) bool {
	return running != "" && !unversioned(card) && card != running
}

// unversioned reports a scorecard version that names no release.
func unversioned(v string) bool { return v == "" || v == "unversioned" }

// worse reports whether scorecard a is the weaker evidence for id: it misses
// the target where b meets it, or both do the same and a has the lower F1.
func worse(a, b domain.Scorecard, id domain.DetectionID, target domain.QualityTarget) bool {
	x, _ := a.Score(id)
	y, _ := b.Score(id)
	if mx, my := target.Met(x), target.Met(y); mx != my {
		return !mx
	}
	return x.F1 < y.F1
}

func hasID(ids []domain.DetectionID, id domain.DetectionID) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}

func coverageFindings(row CoverageRow) []domain.Finding {
	var out []domain.Finding
	res := domain.Resource{Kind: "detection", Name: string(row.ID)}
	if row.Status == CovNotCovered || row.Status == CovBelowTarget || row.Status == CovConfigured {
		msg := string(row.ID) + " is enabled but " + row.Status
		if row.Reason != "" {
			msg += ": " + row.Reason
		}
		out = append(out, domain.Finding{DetectionID: IDNotCovered, Title: "Enabled detection not covered or below target",
			Category: domain.CategoryPosture, Severity: domain.SeverityMedium, Resource: res, Message: msg})
	}
	if row.Severity >= domain.SeverityCritical && row.Status != CovDeterministic {
		out = append(out, domain.Finding{DetectionID: IDDetectionOnly, Title: "Critical detection relies on detection only",
			Category: domain.CategoryPosture, Severity: domain.SeverityHigh, Resource: res,
			Message: string(row.ID) + " is critical and no deterministic control applies (status " + row.Status + ")"})
	}
	return out
}

// QualityIndex answers, at runtime, how good a detector is for an id, from
// the same scorecards and targets (ADR-0018 verdict provenance).
type QualityIndex struct {
	Catalog    *domain.Catalog
	Scorecards []domain.Scorecard
	Targets    domain.QualityTargets
	// Versions are the running versions per detector name.
	Versions func(detector string) string
	// NotAdmitted is why the plugin index does not admit a detector ("":
	// it does, or nil: not known); a bring-your-own detector is rated only
	// on scorecards of its exact build (ADR-0079).
	NotAdmitted func(detector string) string
}

// Quality returns the measured quality of detector for id.
func (q *QualityIndex) Quality(detector string, id domain.DetectionID) (domain.DetectorQuality, bool) {
	if q == nil {
		return domain.DetectorQuality{}, false
	}
	e, ok := q.Catalog.Lookup(id)
	if !ok {
		return domain.DetectorQuality{}, false
	}
	ver := ""
	if q.Versions != nil {
		ver = q.Versions(detector)
	}
	src := CoverageSource{Name: detector, Version: ver}
	if q.NotAdmitted != nil {
		src.NotAdmitted = q.NotAdmitted(detector)
	}
	row, _ := evidence(CoverageInput{Scorecards: q.Scorecards, Targets: q.Targets}, e, src)
	st := row.Status
	if row.Suite == "" {
		st = "unmeasured"
	}
	return domain.DetectorQuality{Detector: detector, Version: ver, Recall: row.Recall, FPR: row.FPR,
		NoRecall: row.NoRecall, NoFPR: row.NoFPR, Status: st}, true
}
