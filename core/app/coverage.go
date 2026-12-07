package app

import (
	"sort"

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
	CovBelowTarget   = "below-target"
	CovNotCovered    = "not-covered"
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
}

// CoverageInput is everything the report is computed from.
type CoverageInput struct {
	Catalog *domain.Catalog
	Profile domain.Profile
	Sources []CoverageSource
	// Scorecards are Bench results; the newest matching one per source wins.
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
	InternalOnly             bool // measured only on Cigua's own suites
	Stale                    bool // scorecard for another version than the one running
	Reason                   string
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

// ComputeCoverage builds the report.
func ComputeCoverage(in CoverageInput) CoverageReport {
	var rep CoverageReport
	for _, e := range in.Catalog.All() {
		if !in.Profile.Rule(e.ID).Enabled || e.Category == domain.CategoryPosture || e.Category == domain.CategoryRedTeam {
			continue
		}
		row := CoverageRow{ID: e.ID, Severity: e.DefaultSeverity}
		best, found := bestEvidence(in, e)
		switch {
		case in.Deterministic[e.ID] != "":
			row.Status, row.Control = CovDeterministic, in.Deterministic[e.ID]
		case in.Unresolved[e.ID] != "":
			row.Status, row.Reason = CovNotCovered, in.Unresolved[e.ID]
		case !found:
			row.Status, row.Reason = CovNotCovered, "no detector or scanner for this id"
		default:
			row = best
			row.Severity = e.DefaultSeverity
		}
		if row.Status == CovDeterministic && found {
			// Detection still adds signal; keep its numbers visible.
			row.Detector, row.Version, row.Suite, row.F1, row.Recall, row.FPR = best.Detector, best.Version, best.Suite, best.F1, best.Recall, best.FPR
		}
		rep.Rows = append(rep.Rows, row)
		rep.Findings = append(rep.Findings, coverageFindings(row)...)
	}
	return rep
}

// bestEvidence picks the best source for an id: covered beats below target,
// measured beats unmeasured; then external suites beat internal ones, then
// higher F1.
func bestEvidence(in CoverageInput, e domain.CatalogEntry) (CoverageRow, bool) {
	target := in.Targets.For(e.Category)
	var rows []CoverageRow
	for _, src := range in.Sources {
		if !hasID(src.IDs, e.ID) {
			continue
		}
		row := CoverageRow{ID: e.ID, Detector: src.Name, Version: src.Version, Status: CovBelowTarget, Reason: "no Bench scorecard (unmeasured)"}
		var sc *domain.Scorecard
		external, current := false, false
		for i := range in.Scorecards {
			s := &in.Scorecards[i]
			if s.Detector != src.Name {
				continue
			}
			if _, ok := s.Score(e.ID); !ok {
				continue
			}
			ext, cur := !in.Targets.Internal[s.Suite], !staleFor(src.Version, s.Version)
			// Prefer scorecards of the running version, then external
			// suites; among those the worst one (the claim must hold on
			// every external suite).
			if sc == nil || cur && !current || cur == current && (ext && !external || ext == external && worse(*s, *sc, e.ID, target)) {
				sc, external, current = s, ext, cur
			}
		}
		if sc != nil {
			d, _ := sc.Score(e.ID)
			row.Suite, row.F1, row.Recall, row.FPR, row.InternalOnly = sc.Suite, d.F1, d.Recall, d.FPR, !external
			row.Stale = !current
			switch {
			case row.Stale:
				row.Reason = "scorecard is for version " + sc.Version + ", " + src.Version + " runs"
			case target.Met(d):
				row.Status, row.Reason = CovCovered, ""
				if !external {
					row.Reason = "measured on internal suites only"
				}
			default:
				row.Reason = "below target on " + sc.Suite
			}
		}
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return CoverageRow{}, false
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if (a.Status == CovCovered) != (b.Status == CovCovered) {
			return a.Status == CovCovered
		}
		if (a.Suite != "") != (b.Suite != "") {
			return a.Suite != "" // measured beats unmeasured
		}
		if a.InternalOnly != b.InternalOnly {
			return !a.InternalOnly
		}
		return a.F1 > b.F1
	})
	return rows[0], true
}

// staleFor reports whether a scorecard of version card does not describe the
// running version (empty and "unversioned" match any).
func staleFor(running, card string) bool {
	return running != "" && card != "" && card != "unversioned" && card != running
}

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
	if row.Status == CovNotCovered || row.Status == CovBelowTarget {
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
	row, found := bestEvidence(CoverageInput{Scorecards: q.Scorecards, Targets: q.Targets,
		Sources: []CoverageSource{{Name: detector, Version: ver, IDs: []domain.DetectionID{id}}}}, e)
	if !found {
		return domain.DetectorQuality{}, false
	}
	st := row.Status
	if row.Suite == "" {
		st = "unmeasured"
	}
	return domain.DetectorQuality{Detector: detector, Version: ver, Recall: row.Recall, FPR: row.FPR, Status: st}, true
}
