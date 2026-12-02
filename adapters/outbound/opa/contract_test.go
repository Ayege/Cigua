package opa

import (
	"context"
	"testing"

	"github.com/thureon/thureon/core/app"
)

// TestUseCaseRulesExist guards the contract between core/app rule names and
// the Rego bundle: every rule a use case queries must be defined.
func TestUseCaseRulesExist(t *testing.T) {
	d, err := New()
	if err != nil {
		t.Fatal(err)
	}
	inputs := map[string]map[string]any{
		app.RuleRuntimeDecision: {"profile": map[string]any{"default_action": "block", "failure_mode": "open", "rules": map[string]any{}}, "detections": []any{}, "failed_detectors": []any{}},
		app.RuleCIGate:          {"profile": map[string]any{"fail_on": "high"}, "findings": []any{}, "failed_scanners": []any{}},
		app.RuleToolCall:        {"call": map[string]any{"agent": "a", "server": "s", "tool": "t", "arguments": map[string]any{}, "protocol": "MCP"}, "policy": map[string]any{"name": "p", "agents": []any{}, "allow": []any{}, "deny": []any{}, "require_approval": []any{}, "default_action": "block", "allowed_peers": []any{}}},
		app.RuleAdmission:       {"artifact": map[string]any{"digest": "sha256:aa"}, "attestations": []any{}, "problems": []any{}, "required": []any{}},
		app.RuleRedTeamGate:     {"profile": map[string]any{"max_risk_score": 40, "max_risk_regression": 5}, "risk": map[string]any{"value": 0}},
		app.RulePosture:         {"assets": []any{}},
		app.RuleBenchGate:       {"candidate": map[string]any{"samples": 0, "errors": 0, "error_rate": 0, "p95_ms": 0, "detections": map[string]any{}}, "limits": map[string]any{}},
	}
	for rule, in := range inputs {
		if _, err := d.Decide(context.Background(), rule, in); err != nil {
			t.Errorf("%s: %v", rule, err)
		}
	}
}
