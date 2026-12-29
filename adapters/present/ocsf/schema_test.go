package ocsf

import (
	"reflect"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

// The ids and names are OCSF 1.8.0's for Detection Finding.
func TestDetectionFindingActionsAreOCSF18(t *testing.T) {
	for _, tc := range []struct {
		action        domain.Action
		actionID      int
		name          string
		dispositionID int
		disposition   string
	}{
		{domain.ActionAllow, 1, "Allowed", 1, "Allowed"},
		{domain.ActionFlag, 1, "Allowed", 17, "Logged"},
		{domain.ActionRedact, 4, "Modified", 11, "Corrected"},
		{domain.ActionRequireApproval, 2, "Denied", 15, "Detected"},
		{domain.ActionBlock, 2, "Denied", 2, "Blocked"},
	} {
		ev := Event(domain.Finding{DetectionID: "EX-DET-001", Action: tc.action}, nil, DefaultProduct)
		got := []any{ev["action_id"], ev["action"], ev["disposition_id"], ev["disposition"]}
		want := []any{tc.actionID, tc.name, tc.dispositionID, tc.disposition}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %v, want %v", tc.action, got, want)
		}
		// action and disposition belong to this profile, which the event
		// has to declare.
		if p := ev["metadata"].(map[string]any)["profiles"]; !reflect.DeepEqual(p, []string{"security_control"}) {
			t.Errorf("%s: metadata.profiles = %v", tc.action, p)
		}
	}
}

// OCSF 1.8.0 gives Vulnerability Finding no evidences attribute, so the
// excerpt goes where Cigua's own attributes go. Neither other class carries
// an action, so neither declares the profile.
func TestOtherFindingClassesAreOCSF18(t *testing.T) {
	cat, err := domain.NewCatalog([]domain.CatalogEntry{
		{ID: "EX-VULN-001", Category: domain.CategorySupplyChain, DefaultSeverity: domain.SeverityHigh, OCSFClass: ClassVulnerabilityFinding},
		{ID: "EX-COMP-001", Category: domain.CategoryPosture, DefaultSeverity: domain.SeverityHigh, OCSFClass: ClassComplianceFinding},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []domain.DetectionID{"EX-VULN-001", "EX-COMP-001"} {
		ev := Event(domain.Finding{DetectionID: id, Evidence: "excerpt"}, cat, DefaultProduct)
		if _, ok := ev["metadata"].(map[string]any)["profiles"]; ok {
			t.Errorf("%s: declares a profile it does not use", id)
		}
		_, evidences := ev["evidences"]
		own := ev["unmapped"].(map[string]any)["cigua"].(map[string]any)["evidence"]
		if id == "EX-VULN-001" && (evidences || own != "excerpt") {
			t.Errorf("%s: evidences %v, unmapped.cigua.evidence %v", id, evidences, own)
		}
		if id == "EX-COMP-001" && (!evidences || own != nil) {
			t.Errorf("%s: evidences %v, unmapped.cigua.evidence %v", id, evidences, own)
		}
	}
}
