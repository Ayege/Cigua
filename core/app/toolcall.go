package app

import (
	"context"
	"encoding/json"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
)

// RuleToolCall is the Rego rule deciding agent tool calls.
const RuleToolCall = "thureon/agent/decision"

// DecideToolCall authorizes an agent's tool call against its AgentPolicy
// (identity, allowlists, argument constraints, human approval) and inspects
// the arguments with the same detectors as any other content.
type DecideToolCall struct {
	Policy  ports.PolicyDecider
	Inspect *InspectContent // optional: argument inspection (TOOL_CALL direction)
}

// Decide returns the verdict for one tool call. Policy errors fail closed.
func (uc *DecideToolCall) Decide(ctx context.Context, p domain.Profile, ap domain.AgentPolicy, call domain.ToolCall) (domain.Verdict, error) {
	v := domain.Verdict{RequestID: call.RequestID, Profile: p.Name}
	dec, err := uc.Policy.Decide(ctx, RuleToolCall, map[string]any{
		"call":   toolCallInput(call),
		"policy": agentPolicyInput(ap),
	})
	if err != nil {
		v.Action = domain.ActionBlock
		v.Reasons = []string{"policy error (fail closed): " + err.Error()}
		return v, nil
	}
	v.Action, v.Reasons, v.DecisionID = dec.Action, dec.Reasons, dec.ID

	if uc.Inspect != nil && v.Action != domain.ActionBlock {
		body, _ := json.Marshal(call.Arguments)
		iv, err := uc.Inspect.Inspect(ctx, p, domain.Content{
			RequestID: call.RequestID,
			Direction: domain.DirectionToolCall,
			Protocol:  call.Protocol,
			Body:      body,
			Attributes: map[string]string{
				"spiffe_id": call.Agent, "tool": call.Tool, "server": call.Server,
			},
		})
		if err != nil {
			return v, err
		}
		v.Detections, v.Findings, v.FailedDetectors = iv.Detections, iv.Findings, iv.FailedDetectors
		if iv.Action > v.Action {
			v.Action = iv.Action
			v.Reasons = append(v.Reasons, iv.Reasons...)
		}
		// Redacting tool arguments silently changes semantics: block instead.
		if v.Action == domain.ActionRedact {
			v.Action = domain.ActionBlock
			v.Reasons = append(v.Reasons, "tool-call arguments cannot be redacted; blocked")
		}
	}
	return v, nil
}

func toolCallInput(c domain.ToolCall) map[string]any {
	args := map[string]any{}
	for k, val := range c.Arguments {
		args[k] = val
	}
	return map[string]any{
		"agent": c.Agent, "server": c.Server, "tool": c.Tool,
		"arguments": args, "protocol": string(c.Protocol),
	}
}

func toolRulesInput(rs []domain.ToolRule) []any {
	out := make([]any, 0, len(rs))
	for _, r := range rs {
		args := map[string]any{}
		for name, c := range r.Args {
			args[name] = map[string]any{
				"pattern": c.Pattern, "enum": stringsToAny(c.Enum),
				"max_length": c.MaxLength, "deny": stringsToAny(c.Deny),
			}
		}
		out = append(out, map[string]any{"server": orStar(r.Server), "tool": orStar(r.Tool), "args": args})
	}
	return out
}

func orStar(s string) string {
	if s == "" {
		return "*"
	}
	return s
}

func agentPolicyInput(ap domain.AgentPolicy) map[string]any {
	return map[string]any{
		"name":             ap.Name,
		"agents":           stringsToAny(ap.Agents),
		"allow":            toolRulesInput(ap.Allow),
		"deny":             toolRulesInput(ap.Deny),
		"require_approval": toolRulesInput(ap.RequireApproval),
		"default_action":   ap.DefaultAction.String(),
		"allowed_peers":    stringsToAny(ap.AllowedPeers),
	}
}
