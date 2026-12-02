package app

import (
	"strings"
	"testing"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports/fakes"
)

func TestReportCompliance(t *testing.T) {
	fw := domain.Framework{ID: "fw", Title: "FW"}
	controls := []domain.Control{
		{ID: "c-detect", Framework: "fw", Detections: []domain.DetectionID{"TH-PI-001", "TH-DLP-001"},
			Evidence: []domain.EvidenceRequirement{{Kind: domain.EvidenceDetection}, {Kind: domain.EvidenceScorecard}}},
		{ID: "c-redteam", Framework: "fw", Evidence: []domain.EvidenceRequirement{{Kind: domain.EvidenceRedTeam}}},
		{ID: "c-high", Framework: "fw", AppliesTo: []string{domain.TierHigh}, Evidence: []domain.EvidenceRequirement{{Kind: domain.EvidenceAudit}}},
		{ID: "c-gpai", Framework: "fw", AppliesTo: []string{domain.TierGPAI}, Evidence: []domain.EvidenceRequirement{{Kind: domain.EvidenceAIBOM}}},
		{ID: "c-posture", Framework: "fw", Evidence: []domain.EvidenceRequirement{{Kind: domain.EvidencePosture, IDs: []domain.DetectionID{"TH-POS-017"}}}},
		{ID: "c-posture-other", Framework: "fw", Evidence: []domain.EvidenceRequirement{{Kind: domain.EvidencePosture, IDs: []domain.DetectionID{"TH-POS-005"}}}},
	}
	ev := []domain.Evidence{
		{Kind: domain.EvidenceDetection, Source: "plugins.yaml", Covers: []domain.DetectionID{"TH-PI-001", "TH-DLP-001"}, Passed: true},
		{Kind: domain.EvidenceScorecard, Source: "sc.yaml", Covers: []domain.DetectionID{"TH-PI-001"}, Passed: true},
		{Kind: domain.EvidenceRedTeam, Source: "rt.json", Passed: false, Detail: "risk 64 above 40"},
		{Kind: domain.EvidenceAudit, Source: "audit", Passed: true},
		{Kind: domain.EvidencePosture, Source: "register", Passed: true},
		{Kind: domain.EvidencePosture, Source: "register", Covers: []domain.DetectionID{"TH-POS-017"}, Passed: false, Detail: "chatbot lacks human_oversight"},
	}
	reg := []domain.RegisterEntry{{Asset: "chatbot", RiskTier: domain.TierHigh}}
	r, err := (&ReportCompliance{Clock: fakes.Clock{T: t0}}).Report(fw, controls, ev, reg)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]domain.ControlStatus{
		"c-detect": domain.StatusGap, "c-redteam": domain.StatusGap, "c-high": domain.StatusEvidence,
		"c-gpai": domain.StatusNotApplicable, "c-posture": domain.StatusGap, "c-posture-other": domain.StatusEvidence,
	}
	for _, res := range r.Results {
		if res.Status != want[res.Control.ID] {
			t.Errorf("%s: status %s, want %s (gaps %v)", res.Control.ID, res.Status, want[res.Control.ID], res.Gaps)
		}
		if res.Status == domain.StatusGap && len(res.Gaps) == 0 {
			t.Errorf("%s: a gap must be named", res.Control.ID)
		}
		if res.Status == domain.StatusNotApplicable && res.Reason == "" {
			t.Errorf("%s: not-applicable needs a reason", res.Control.ID)
		}
	}
	gaps := strings.Join(r.Results[0].Gaps, ";")
	if !strings.Contains(gaps, "TH-DLP-001") || strings.Contains(gaps, "TH-PI-001") {
		t.Errorf("c-detect gaps must name exactly the unmeasured id: %v", gaps)
	}
	if !strings.Contains(strings.Join(r.Results[1].Gaps, ";"), "risk 64") {
		t.Errorf("a failing item must be named: %v", r.Results[1].Gaps)
	}
	if r.Disclaimer == "" || r.Count(domain.StatusEvidence) != 2 || r.Count(domain.StatusGap) != 3 || r.Count(domain.StatusNotApplicable) != 1 {
		t.Errorf("summary: %+v", r)
	}
}

// Without a register, tier-scoped controls are a gap: Thureon cannot tell
// whether they apply, so it never silently drops them.
func TestComplianceWithoutRegisterIsAGap(t *testing.T) {
	c := []domain.Control{{ID: "c", Framework: "fw", AppliesTo: []string{domain.TierHigh}, Evidence: []domain.EvidenceRequirement{{Kind: domain.EvidenceAudit}}}}
	r, _ := (&ReportCompliance{Clock: fakes.Clock{T: t0}}).Report(domain.Framework{ID: "fw"}, c, []domain.Evidence{{Kind: domain.EvidenceAudit, Passed: true}}, nil)
	if r.Results[0].Status != domain.StatusGap || !strings.Contains(r.Results[0].Gaps[0], "applicability unknown") {
		t.Fatalf("%+v", r.Results[0])
	}
}

func TestComplianceUnknownFramework(t *testing.T) {
	if _, err := (&ReportCompliance{Clock: fakes.Clock{T: t0}}).Report(domain.Framework{ID: "x"}, nil, nil, nil); err == nil {
		t.Fatal("a framework without controls must be an error")
	}
}

func TestRegisterEntryMissing(t *testing.T) {
	if m := (domain.RegisterEntry{Owner: "a", Purpose: "b", RiskTier: "high", ApprovedBy: "c", DataCategories: []string{"x"}}).Missing(); len(m) != 0 {
		t.Fatalf("complete entry reported missing %v", m)
	}
	if m := (domain.RegisterEntry{Owner: "a"}).Missing(); len(m) != 4 {
		t.Fatalf("missing = %v", m)
	}
}

func TestTaggedRequirementOnlyAcceptsTaggedEvidence(t *testing.T) {
	c := []domain.Control{{ID: "c", Framework: "fw", Evidence: []domain.EvidenceRequirement{{Kind: domain.EvidencePolicy, Tag: "token-budget"}}}}
	agentOnly := []domain.Evidence{{Kind: domain.EvidencePolicy, Tags: []string{"agent-policy"}, Passed: true}}
	r, _ := (&ReportCompliance{Clock: fakes.Clock{T: t0}}).Report(domain.Framework{ID: "fw"}, c, agentOnly, nil)
	if r.Results[0].Status != domain.StatusGap || !strings.Contains(r.Results[0].Gaps[0], "policy/token-budget") {
		t.Fatalf("untagged evidence must not satisfy a tagged requirement: %+v", r.Results[0])
	}
	r, _ = (&ReportCompliance{Clock: fakes.Clock{T: t0}}).Report(domain.Framework{ID: "fw"}, c, append(agentOnly, domain.Evidence{Kind: domain.EvidencePolicy, Tags: []string{"token-budget"}, Passed: true}), nil)
	if r.Results[0].Status != domain.StatusEvidence {
		t.Fatalf("%+v", r.Results[0])
	}
}

// T121: no status, gap or reason claims conformity.
func TestNoConformityVocabulary(t *testing.T) {
	for _, s := range []domain.ControlStatus{domain.StatusEvidence, domain.StatusGap, domain.StatusNotApplicable} {
		if strings.Contains(strings.ToLower(string(s)), "compliant") {
			t.Fatal(s)
		}
	}
	if strings.Contains(strings.ToLower(domain.ComplianceDisclaimer), "compliant") || !strings.Contains(domain.ComplianceDisclaimer, "not a certification") {
		t.Fatal("the disclaimer must deny certification without claiming conformity")
	}
}
