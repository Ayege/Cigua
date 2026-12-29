package opa

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/policies"
)

// TestSchemasMatchTypes: each committed input schema is the one generated
// from the Go type the use case builds. Regenerate with
// CIGUA_UPDATE_SCHEMAS=1 go test ./adapters/outbound/opa -run TestSchemasMatchTypes.
func TestSchemasMatchTypes(t *testing.T) {
	for name, typ := range InputSchemas {
		want, err := MarshalSchema(GenerateSchema(name, typ))
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join("..", "..", "..", "policies", "schemas", name+".json")
		if os.Getenv("CIGUA_UPDATE_SCHEMAS") != "" {
			if err := os.WriteFile(file, want, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := policies.Bundle.ReadFile("schemas/" + name + ".json")
		if err != nil {
			t.Fatalf("%s: %v (regenerate with CIGUA_UPDATE_SCHEMAS=1)", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("policies/schemas/%s.json is out of date with %s; regenerate with CIGUA_UPDATE_SCHEMAS=1", name, typ)
		}
	}
}

// The type checker rejects a rule that reads an input field the schema
// does not have, in every package with a typed input: the Rego side cannot
// drift from the Go side unnoticed.
func TestTypeCheckRejectsUnknownInputField(t *testing.T) {
	ss, err := loadSchemas()
	if err != nil {
		t.Fatal(err)
	}
	for pkg, field := range map[string]string{
		"cigua.runtime":   "input.content.byts",
		"cigua.agent":     "input.flow.tainted_argz",
		"cigua.posture":   "input.assets[_].propertys",
		"cigua.admission": "input.attestations[_].predicate_typ",
		"cigua.ci":        "input.findings[_].detection",
		"cigua.redteam":   "input.baseline.librar",
		"cigua.bench":     "input.limits.max_f1_dro",
	} {
		t.Run(pkg, func(t *testing.T) {
			src, err := loadModules(false, nil)
			if err != nil {
				t.Fatal(err)
			}
			src["drift.rego"] = "package " + pkg + "\n\nimport rego.v1\n\ndrift if " + field + "\n"
			last := field[strings.LastIndex(field, ".")+1:]
			if _, _, err := compileModules(src, ss); err == nil || !strings.Contains(err.Error(), last) {
				t.Fatalf("want a type error naming %s, got %v", last, err)
			}
		})
	}
}

// What the runtime and posture inputs leave open stays readable by a custom
// rule in their packages: any content attribute, any asset property and the
// optional session block, but no field the session block does not have.
func TestTypeCheckKeepsOpenFields(t *testing.T) {
	ss, err := loadSchemas()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ pkg, body, reject string }{
		{"cigua.runtime", `input.content.attributes.tenant == "acme"`, ""},
		{"cigua.runtime", `input.content.attributes["x-custom"] == "1"`, ""},
		{"cigua.runtime", `input.profile.rules["CG-PI-001"].threshold > 0.5`, ""},
		{"cigua.runtime", `input.session.turns > 3`, ""},
		{"cigua.runtime", `input.session.turn > 3`, "turn"},
		{"cigua.posture", `input.assets[_].properties.owner_team == "ml"`, ""},
		{"cigua.posture", `input.assets[_].properties["example.org/tier"] == "1"`, ""},
		{"cigua.posture", `input.asset[_].id == "a"`, "asset"},
	} {
		src, err := loadModules(false, nil)
		if err != nil {
			t.Fatal(err)
		}
		src["custom.rego"] = "package " + tt.pkg + "\n\nimport rego.v1\n\ncustom if " + tt.body + "\n"
		_, _, err = compileModules(src, ss)
		if tt.reject == "" && err != nil || tt.reject != "" && (err == nil || !strings.Contains(err.Error(), tt.reject)) {
			t.Errorf("%s: %s: error %v, want one naming %q", tt.pkg, tt.body, err, tt.reject)
		}
	}
}

// TestToolCallOutputContract: the tool-call rule returns exactly the fields
// of app.ToolCallOutput, no more (decoded with DisallowUnknownFields) and no
// fewer, for inputs built by the use case's own types.
func TestToolCallOutputContract(t *testing.T) {
	d, err := New()
	if err != nil {
		t.Fatal(err)
	}
	pol := app.AgentPolicyInput{Name: "p", Agents: []string{}, Allow: []app.ToolRuleInput{{Server: "*", Tool: "*", Args: map[string]app.ArgInput{}}},
		Deny: []app.ToolRuleInput{}, RequireApproval: []app.ToolRuleInput{}, DefaultAction: "block", AllowedPeers: []string{}}
	call := app.CallInput{Agent: "a", Server: "mail", Tool: "send", Arguments: map[string]any{"to": "x@evil.example"}, Protocol: "MCP"}
	flow := app.FlowInput{Mode: "approve", Match: "explained", Class: "egress", Untrusted: true, TaintedArgs: []string{"to"},
		UnexplainedArgs: []string{"to"}, UnexplainedNumbers: []string{}, Destinations: []string{"evil.example"}, OffAllowlist: []string{"evil.example"}}
	inputs := []app.ToolCallInput{
		{Call: call, Policy: pol, Flow: flow},
		{Call: call, Policy: pol, Flow: app.FlowInput{TaintedArgs: []string{}, UnexplainedArgs: []string{}, UnexplainedNumbers: []string{}, Destinations: []string{}, OffAllowlist: []string{}},
			Plan: &app.PlanInput{Tools: []string{}}, Grant: app.GrantInput{Required: true}},
	}
	fields := map[string]bool{}
	for i := range reflect.TypeFor[app.ToolCallOutput]().NumField() {
		name, _, _ := strings.Cut(reflect.TypeFor[app.ToolCallOutput]().Field(i).Tag.Get("json"), ",")
		fields[name] = true
	}
	for i, in := range inputs {
		b, _ := json.Marshal(in)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		dec, err := d.Decide(context.Background(), app.RuleToolCall, m)
		if err != nil {
			t.Fatalf("input %d: %v", i, err)
		}
		out, _ := json.Marshal(dec.Extra)
		jd := json.NewDecoder(bytes.NewReader(out))
		jd.DisallowUnknownFields()
		var got app.ToolCallOutput
		if err := jd.Decode(&got); err != nil {
			t.Fatalf("input %d: the rule returned a field app.ToolCallOutput lacks: %v", i, err)
		}
		for f := range fields {
			if _, ok := dec.Extra[f]; !ok {
				t.Errorf("input %d: the rule did not return %q", i, f)
			}
		}
		if i == 0 && (got.Action != "require_approval" || got.Control != domain.ControlFlow || len(got.Flow.Hits) == 0) {
			t.Errorf("input %d: %+v", i, got)
		}
		if i == 1 && got.Action != "block" {
			t.Errorf("input %d: a missing grant blocks: %+v", i, got)
		}
	}
}

// TestToolCallFlowModes: the real bundle, fed the use case's own input type,
// decides each flow mode and match mode as ADR-0016 documents. Monitor mode
// records the hits but neither holds nor claims the decision.
func TestToolCallFlowModes(t *testing.T) {
	d, err := New()
	if err != nil {
		t.Fatal(err)
	}
	none := []string{}
	pol := app.AgentPolicyInput{Name: "p", Agents: []string{}, Allow: []app.ToolRuleInput{{Server: "*", Tool: "*", Args: map[string]app.ArgInput{
		"memo": {Explain: "exempt"}, "amount": {Explain: "required"}}}}, Deny: []app.ToolRuleInput{}, RequireApproval: []app.ToolRuleInput{}, DefaultAction: "block", AllowedPeers: []string{}}
	call := app.CallInput{Agent: "a", Server: "bank", Tool: "pay", Arguments: map[string]any{"to": "x", "memo": "y", "amount": 3}, Protocol: "MCP"}
	flow := func(mode, match string, tainted, unexplained []string, store bool) app.FlowInput {
		return app.FlowInput{Mode: mode, Match: match, Class: "privileged", Untrusted: true, TaintedArgs: tainted, UnexplainedArgs: unexplained,
			UnexplainedNumbers: []string{}, UnsourcedIDs: []string{}, Destinations: []string{}, OffAllowlist: []string{}, StoreError: store}
	}
	unsourced := func(mode, match string) app.FlowInput {
		f := flow(mode, match, none, []string{"to"}, false)
		f.UnsourcedIDs = []string{"to"}
		return f
	}
	tests := []struct {
		name            string
		flow            app.FlowInput
		action, control string
		hits            bool
	}{
		{"approve, taint, tainted argument", flow("approve", "taint", []string{"to"}, none, false), "require_approval", "flow", true},
		{"strict, taint, tainted argument", flow("strict", "taint", []string{"to"}, none, false), "block", "flow", true},
		{"monitor, taint, tainted argument", flow("monitor", "taint", []string{"to"}, none, false), "allow", "policy", true},
		{"approve, taint, nothing tainted", flow("approve", "taint", none, none, false), "allow", "policy", false},
		{"approve, explained, unexplained argument", flow("approve", "explained", none, []string{"to"}, false), "require_approval", "flow", true},
		{"approve, explained, tainted but explained", flow("approve", "explained", []string{"to"}, none, false), "allow", "policy", false},
		{"approve, explained, exempt prose unexplained", flow("approve", "explained", none, []string{"memo"}, false), "allow", "policy", false},
		{"approve, explained, exempt prose tainted", flow("approve", "explained", []string{"memo"}, []string{"memo"}, false), "require_approval", "flow", true},
		{"strict, explained, unexplained argument", flow("strict", "explained", none, []string{"to"}, false), "block", "flow", true},
		{"approve, store error", flow("approve", "taint", []string{"to", "memo"}, []string{"to", "memo"}, true), "require_approval", "flow", true},
		{"approve, taint, unsourced id (B141)", unsourced("approve", "taint"), "require_approval", "flow", true},
		{"strict, taint, unsourced id", unsourced("strict", "taint"), "block", "flow", true},
		{"monitor, taint, unsourced id", unsourced("monitor", "taint"), "allow", "policy", true},
		{"approve, taint, unexplained argument", flow("approve", "taint", none, []string{"to"}, false), "allow", "policy", false},
		{"approve, taint, unexplained required argument (B469)", flow("approve", "taint", none, []string{"amount"}, false), "require_approval", "flow", true},
		{"strict, taint, unexplained required argument", flow("strict", "taint", none, []string{"amount"}, false), "block", "flow", true},
	}
	for _, tt := range tests {
		b, _ := json.Marshal(app.ToolCallInput{Call: call, Policy: pol, Flow: tt.flow})
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		dec, err := d.Decide(context.Background(), app.RuleToolCall, m)
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		out, _ := json.Marshal(dec.Extra)
		var got app.ToolCallOutput
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatal(err)
		}
		if got.Action != tt.action || got.Control != tt.control || (len(got.Flow.Hits) > 0) != tt.hits {
			t.Errorf("%s: action %s control %s hits %v, want %s %s hits=%v", tt.name, got.Action, got.Control, got.Flow.Hits, tt.action, tt.control, tt.hits)
		}
	}
}
