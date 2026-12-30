package app

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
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

// TestToolCallInputCarriesThePolicy: every part of the AgentPolicy reaches
// cigua/agent/decision, argument constraints included, with "*" for an
// empty server or tool and empty lists rather than null, so a field the use
// case dropped cannot silently switch a constraint off in Rego.
func TestToolCallInputCarriesThePolicy(t *testing.T) {
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{RuleToolCall: func(map[string]any) domain.Decision {
		return domain.Decision{Action: domain.ActionAllow, Allowed: true}
	}}}
	ap := domain.AgentPolicy{Name: "payments", Agents: []string{"spiffe://a/bot"}, DefaultAction: domain.ActionBlock,
		Allow: []domain.ToolRule{{Server: "bank", Tool: "send_money", Args: map[string]domain.ArgConstraint{
			"amount": {Pattern: `[0-9]+`, MaxLength: 6},
			"memo":   {Deny: []string{"ignore previous"}, Explain: domain.ArgExplainExempt},
			"to":     {Enum: []string{"GB29NWBK60161331926819"}},
		}}},
		Deny:      []domain.ToolRule{{Tool: "delete_*"}},
		CallOrder: []domain.OrderRule{{Tool: "send_*", After: domain.ToolRef{Server: "*", Tool: "look_up"}}},
	}
	uc := &DecideToolCall{Policy: pol}
	call := domain.ToolCall{Agent: "spiffe://a/bot", Server: "bank", Tool: "send_money", Arguments: map[string]any{"amount": "12"}}
	if _, err := uc.Decide(context.Background(), domain.DefaultProfile(), ap, call); err != nil {
		t.Fatal(err)
	}
	if len(pol.Calls) != 1 || pol.Calls[0].Rule != RuleToolCall {
		t.Fatalf("policy calls: %+v", pol.Calls)
	}
	arg := func(pattern string, enum []any, maxLength string, deny []any, explain string) map[string]any {
		return map[string]any{"pattern": pattern, "enum": enum, "max_length": json.Number(maxLength), "deny": deny, "explain": explain}
	}
	want := map[string]any{
		"name": "payments", "agents": []any{"spiffe://a/bot"}, "default_action": "block", "allowed_peers": []any{},
		"allow": []any{map[string]any{"server": "bank", "tool": "send_money", "args": map[string]any{
			"amount": arg(`[0-9]+`, []any{}, "6", []any{}, ""),
			"memo":   arg("", []any{}, "0", []any{"ignore previous"}, "exempt"),
			"to":     arg("", []any{"GB29NWBK60161331926819"}, "0", []any{}, ""),
		}}},
		"deny":             []any{map[string]any{"server": "*", "tool": "delete_*", "args": map[string]any{}}},
		"require_approval": []any{},
		"call_order":       []any{map[string]any{"server": "*", "tool": "send_*", "after": map[string]any{"server": "*", "tool": "look_up"}}},
	}
	if got := pol.Calls[0].Input["policy"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("policy input:\n got %#v\nwant %#v", got, want)
	}
}
