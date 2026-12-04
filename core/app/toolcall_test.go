package app

import (
	"testing"

	"github.com/ayege/cigua/core/domain"
)

// The stricter of the policy verdict and the argument inspection decides,
// and the verdict names the control that decided (ADR-0018).
func TestCombine(t *testing.T) {
	det := []domain.Finding{{DetectionID: "CG-AG-006"}}
	tests := []struct {
		name        string
		policy      domain.Verdict
		inspection  domain.Verdict
		want        domain.Action
		wantControl string
	}{
		{"policy allow, clean arguments",
			domain.Verdict{Action: domain.ActionAllow, Control: domain.ControlPolicy}, domain.Verdict{Action: domain.ActionAllow},
			domain.ActionAllow, domain.ControlPolicy},
		{"policy allow, a detector blocks",
			domain.Verdict{Action: domain.ActionAllow, Control: domain.ControlPolicy}, domain.Verdict{Action: domain.ActionBlock, Control: domain.ControlDetector, Findings: det},
			domain.ActionBlock, domain.ControlDetector},
		{"flow approval, a detector blocks",
			domain.Verdict{Action: domain.ActionRequireApproval, Control: domain.ControlFlow}, domain.Verdict{Action: domain.ActionBlock, Control: domain.ControlDetector, Findings: det},
			domain.ActionBlock, domain.ControlDetector},
		{"flow approval, a detector flags",
			domain.Verdict{Action: domain.ActionRequireApproval, Control: domain.ControlFlow}, domain.Verdict{Action: domain.ActionFlag, Control: domain.ControlDetector, Findings: det},
			domain.ActionRequireApproval, domain.ControlFlow},
		{"tie: the policy stands",
			domain.Verdict{Action: domain.ActionBlock, Control: domain.ControlFlow}, domain.Verdict{Action: domain.ActionBlock, Control: domain.ControlDetector, Findings: det},
			domain.ActionBlock, domain.ControlFlow},
		{"a failed detector closes the call",
			domain.Verdict{Action: domain.ActionAllow, Control: domain.ControlPolicy}, domain.Verdict{Action: domain.ActionBlock, FailedDetectors: []string{"pg"}},
			domain.ActionBlock, domain.ControlPolicy},
		{"redaction of arguments becomes a block",
			domain.Verdict{Action: domain.ActionAllow}, domain.Verdict{Action: domain.ActionRedact, Control: domain.ControlDetector, Findings: det},
			domain.ActionBlock, domain.ControlDetector},
	}
	for _, tt := range tests {
		got := combine(tt.policy, tt.inspection)
		if got.Action != tt.want || got.Control != tt.wantControl {
			t.Errorf("%s: %v control %q, want %v control %q", tt.name, got.Action, got.Control, tt.want, tt.wantControl)
		}
		if len(got.Findings) != len(tt.inspection.Findings) {
			t.Errorf("%s: findings of the inspection were dropped", tt.name)
		}
	}
}
