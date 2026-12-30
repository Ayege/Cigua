package app

import (
	"reflect"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

// TestDecisionFieldsReadEveryField: each field of the decision registry reads
// its own member of the event. Every member has a value of its own here, so a
// field wired to the wrong member fails. Expected values are written by hand.
func TestDecisionFieldsReadEveryField(t *testing.T) {
	d := domain.DecisionEvent{
		ID: "d-1", Time: qnow, Kind: domain.KindShadowDisagreement, Action: domain.ActionRequireApproval, Control: "flow",
		RequestID: "req-1", Session: "sess-1", Agent: "spiffe://x/agent", Route: "route-1",
		Protocol: domain.Protocol("MCP"), Direction: domain.Direction("TOOL_CALL"), Profile: "strict",
		Server: "mail", Tool: "send", ToolClass: domain.ToolClassName("egress"), ArgsDigest: "sha256:ab",
		FlowMode: "approve", Untrusted: true, TaintedName: true, TaintedArgs: []string{"to"},
		Destinations: []string{"evil.example"}, OffAllowlist: []string{"off.example"}, FlowHits: []string{"hit-1"},
		FlowMatch: "taint", UnexplainedArgs: []string{"body"}, UnsourcedIDs: []string{"iban"},
		FlowSaturated: true, NoSession: true, UnknownSession: true,
		SessionSource: domain.SessionFromClaim, ParentSource: domain.SessionFromClient,
		ParentAgent: "spiffe://x/parent", ParentSession: "sess-0", RootSession: "sess-root",
		Provenance: "untrusted", ProvenanceError: "lookup", OffPlan: true, GrantID: "g-1", ApprovalID: "a-1",
		Detections: []domain.DetectionID{"CG-AG-001", "CG-PI-003"}, CoverageStatus: "measured",
		Actor: "alice", DecidedBy: "bob", Detector: "pi-model", LiveAction: domain.ActionBlock,
		A2ADelegatedBy: "policy-a",
	}
	want := map[string][]string{
		"kind": {"shadow_disagreement"}, "action": {"require_approval"}, "control": {"flow"},
		"agent": {"spiffe://x/agent"}, "session": {"sess-1"}, "route": {"route-1"}, "tool": {"send"}, "server": {"mail"},
		"class": {"egress"}, "detection": {"CG-AG-001", "CG-PI-003"}, "coverage": {"measured"},
		"untrusted": {"true"}, "off_plan": {"true"}, "actor": {"alice"}, "decided_by": {"bob"}, "detector": {"pi-model"},
		"live_action": {"block"}, "direction": {"TOOL_CALL"}, "protocol": {"MCP"}, "profile": {"strict"},
		"flow_mode": {"approve"}, "provenance": {"untrusted"}, "tainted_name": {"true"}, "tainted_arg": {"to"},
		"destination": {"evil.example"}, "off_allowlist": {"off.example"}, "flow_hit": {"hit-1"}, "flow_match": {"taint"},
		"unexplained_arg": {"body"}, "unsourced_id": {"iban"}, "flow_saturated": {"true"}, "no_session": {"true"},
		"unknown_session": {"true"}, "session_source": {string(domain.SessionFromClaim)},
		"parent_source": {string(domain.SessionFromClient)}, "parent_agent": {"spiffe://x/parent"},
		"parent_session": {"sess-0"}, "root_session": {"sess-root"}, "a2a_delegated_by": {"policy-a"},
		"provenance_error": {"lookup"}, "grant": {"g-1"}, "approval": {"a-1"}, "args_digest": {"sha256:ab"},
		"request": {"req-1"}, "uid": {"d-1"},
	}
	fs := DecisionFields()
	for _, f := range fs.Fields() {
		w, ok := want[f.Name]
		if !ok {
			t.Errorf("field %q has no expected value in this test: add one", f.Name)
			continue
		}
		if got := f.Get(d); !reflect.DeepEqual(got, w) {
			t.Errorf("field %q = %q, want %q", f.Name, got, w)
		}
		delete(want, f.Name)
	}
	for name := range want {
		t.Errorf("the registry has no field %q", name)
	}
	if fs.ID(d) != "d-1" || !fs.Time(d).Equal(qnow) {
		t.Errorf("id %q, time %v", fs.ID(d), fs.Time(d))
	}

	// live_action is the action taken beside a shadow detector, so no other kind has one.
	d.Kind = domain.KindToolCall
	for _, f := range fs.Fields() {
		if f.Name == "live_action" {
			if got := f.Get(d); len(got) != 0 {
				t.Errorf("live_action of a tool call = %q, want none", got)
			}
		}
	}
}
