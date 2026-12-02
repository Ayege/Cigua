package app

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
)

// ReportCompliance maps a framework's controls to collected evidence
// (Phase 20.2, ADR-0021). Each control gets exactly one status: evidence (all
// required evidence is present and passing), gap (each missing or failing
// item is named) or not-applicable (no registered AI system is in a risk
// tier the control applies to). It never reports conformity (threat T121).
type ReportCompliance struct {
	Clock ports.Clock
}

// Report builds the report for framework fw. controls are that framework's
// controls in catalog order.
func (uc *ReportCompliance) Report(fw domain.Framework, controls []domain.Control, ev []domain.Evidence, register []domain.RegisterEntry) (domain.ComplianceReport, error) {
	if len(controls) == 0 {
		return domain.ComplianceReport{}, fmt.Errorf("framework %s has no controls", fw.ID)
	}
	r := domain.ComplianceReport{Framework: fw, Generated: uc.Clock.Now().UTC(), Evidence: ev,
		Disclaimer: domain.ComplianceDisclaimer}
	tiers := map[string]bool{}
	for _, e := range register {
		r.Scope = append(r.Scope, e.Asset)
		if e.RiskTier != "" {
			tiers[e.RiskTier] = true
		}
	}
	sort.Strings(r.Scope)
	for _, c := range controls {
		r.Results = append(r.Results, evaluateControl(c, ev, register, tiers))
	}
	return r, nil
}

func evaluateControl(c domain.Control, ev []domain.Evidence, register []domain.RegisterEntry, tiers map[string]bool) domain.ControlResult {
	res := domain.ControlResult{Control: c}
	if len(c.AppliesTo) > 0 {
		if len(register) == 0 {
			// Without a register Thureon cannot tell whether the control
			// applies: that is a gap, never a silent not-applicable.
			res.Gaps = append(res.Gaps, "applicability unknown: no AI system register (the control applies to risk tier "+strings.Join(c.AppliesTo, ", ")+")")
		} else if !slices.ContainsFunc(c.AppliesTo, func(t string) bool { return tiers[t] }) {
			res.Status = domain.StatusNotApplicable
			res.Reason = "no registered AI system is in risk tier " + strings.Join(c.AppliesTo, ", ")
			return res
		}
	}
	used := map[int]bool{}
	for _, req := range c.Evidence {
		gaps, idx := checkRequirement(c, req, ev)
		res.Gaps = append(res.Gaps, gaps...)
		for _, i := range idx {
			used[i] = true
		}
	}
	for i := range ev {
		if used[i] {
			res.Evidence = append(res.Evidence, ev[i])
		}
	}
	if len(res.Gaps) > 0 {
		res.Status = domain.StatusGap
	} else {
		res.Status = domain.StatusEvidence
	}
	return res
}

// checkRequirement returns the gaps for one requirement and the indexes of
// the evidence items that support or contradict it.
func checkRequirement(c domain.Control, req domain.EvidenceRequirement, ev []domain.Evidence) ([]string, []int) {
	ids := req.IDs
	if ids == nil && (req.Kind == domain.EvidenceDetection || req.Kind == domain.EvidenceScorecard) {
		ids = c.Detections
	}
	var idx []int
	var failed []string
	covered := map[domain.DetectionID]bool{}
	passed := false
	for i, e := range ev {
		if e.Kind != req.Kind || (req.Tag != "" && !slices.Contains(e.Tags, req.Tag)) {
			continue
		}
		relevant := len(ids) == 0 || len(e.Covers) == 0 || slices.ContainsFunc(e.Covers, func(id domain.DetectionID) bool { return slices.Contains(ids, id) })
		if !relevant {
			continue
		}
		idx = append(idx, i)
		if !e.Passed {
			failed = append(failed, describe(e))
			continue
		}
		passed = true
		for _, id := range e.Covers {
			covered[id] = true
		}
	}
	label := string(req.Kind)
	if req.Tag != "" {
		label += "/" + req.Tag
	}
	if req.Note != "" {
		label += " (" + req.Note + ")"
	}
	var gaps []string
	for _, f := range failed {
		gaps = append(gaps, label+": "+f)
	}
	switch req.Kind {
	case domain.EvidenceDetection, domain.EvidenceScorecard, domain.EvidencePolicy:
		// Coverage: every required id must be covered by passing evidence.
		var missing []string
		for _, id := range ids {
			if !covered[id] {
				missing = append(missing, string(id))
			}
		}
		switch {
		case len(ids) == 0 && !passed:
			gaps = append(gaps, "no "+label+" evidence")
		case len(missing) > 0:
			gaps = append(gaps, "no "+label+" evidence for "+strings.Join(missing, ", "))
		}
	default:
		// Presence: at least one passing item, and nothing failing.
		if !passed && len(failed) == 0 {
			gaps = append(gaps, "no "+label+" evidence")
		}
	}
	return gaps, idx
}

func describe(e domain.Evidence) string {
	d := e.Detail
	if d == "" {
		d = "failed"
	}
	if e.Source != "" {
		d += " [" + e.Source + "]"
	}
	return d
}
