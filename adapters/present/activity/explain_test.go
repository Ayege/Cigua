package activity

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

func toolCall(mut func(*domain.DecisionEvent)) domain.DecisionEvent {
	e := domain.DecisionEvent{ID: "d1", Time: time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC), Kind: domain.KindToolCall,
		Agent: "spiffe://acme/bot", Server: "mail", Tool: "send", ToolClass: domain.ClassEgress, FlowMode: domain.FlowApprove}
	mut(&e)
	return e
}

func TestExplain(t *testing.T) {
	hit := "argument to of mail/send comes from untrusted content (class egress)"
	for _, tc := range []struct {
		name     string
		e        domain.DecisionEvent
		outcome  string
		want     []string // each must be one of Why
		mustNot  []string // substrings no line may hold
		whyFirst string   // optional: the first Why line
	}{
		{name: "flow hold", e: toolCall(func(e *domain.DecisionEvent) {
			e.Action, e.Control, e.Untrusted, e.TaintedArgs = domain.ActionRequireApproval, domain.ControlFlow, true, []string{"to"}
			e.FlowHits, e.Reasons = []string{hit}, []string{"flow control: " + hit}
		}),
			outcome:  "Held for approval by information-flow control (flow mode approve).",
			whyFirst: `Argument "to" of mail/send comes from untrusted content (class egress).`,
			mustNot:  []string{"flow control: argument", "carry values seen"}},
		{name: "strict block", e: toolCall(func(e *domain.DecisionEvent) {
			e.Action, e.Control, e.FlowMode = domain.ActionBlock, domain.ControlFlow, domain.FlowStrict
			e.FlowHits = []string{"egress to evil.example after reading untrusted content; not in the egress allowlist"}
		}),
			outcome: "Blocked by information-flow control (flow mode strict).",
			want:    []string{"Egress to evil.example after reading untrusted content; not in the egress allowlist."}},
		{name: "monitor does not decide", e: toolCall(func(e *domain.DecisionEvent) {
			e.Action, e.FlowMode, e.FlowHits = domain.ActionAllow, domain.FlowMonitor, []string{hit}
		}),
			outcome: "Allowed: flow control is in monitor mode, so what it found below did not decide."},
		{name: "policy denial keeps its reason", e: toolCall(func(e *domain.DecisionEvent) {
			e.Action, e.Control, e.Reasons = domain.ActionBlock, domain.ControlPolicy, []string{"tool mail/send is denied"}
		}),
			outcome: "Blocked by the AgentPolicy.", want: []string{"Tool mail/send is denied."}},
		{name: "tainted argument of a read tool does not decide", e: toolCall(func(e *domain.DecisionEvent) {
			e.Action, e.ToolClass, e.Untrusted, e.TaintedArgs = domain.ActionAllow, domain.ClassRead, true, []string{"q", "page"}
		}),
			outcome: "Allowed.",
			want: []string{`Arguments "q", "page" carry values seen in untrusted content; flow control checks only privileged and egress tools, and this one is read.`,
				"This session had read untrusted content (tool results, retrieved text, files, other agents or extracted media)."}},
		{name: "unsourced address of a read tool does not decide", e: toolCall(func(e *domain.DecisionEvent) {
			e.Action, e.ToolClass, e.Untrusted, e.UnsourcedIDs = domain.ActionAllow, domain.ClassRead, true, []string{"to"}
		}),
			outcome: "Allowed.",
			want:    []string{`Argument "to" holds an identifier or address no content the session read carries; flow control checks only privileged and egress tools, and this one is read.`}},
		{name: "fail closed", e: toolCall(func(e *domain.DecisionEvent) {
			e.Action, e.Control, e.ProvenanceError, e.FlowSaturated = domain.ActionRequireApproval, domain.ControlFlow, "lookup", true
			e.FlowHits = []string{"flow state for mail/send could not be read (fail closed)"}
		}),
			outcome: "Held for approval by information-flow control (flow mode approve).",
			want: []string{"The flow state could not be read, so the call was assessed as untrusted, tainted and unexplained (fail closed).",
				"The session's flow state reached its bound, so every argument counted as tainted (fail closed)."},
			mustNot: []string{"Flow state for mail/send"}},
		{name: "sessions and headers", e: toolCall(func(e *domain.DecisionEvent) {
			e.Action, e.SessionSource, e.ParentSource, e.NoSession = domain.ActionAllow, domain.SessionFromClient, domain.ParentUnseen, true
			e.UntrustedInputs = []string{"x-cigua-route=admin", "x-cigua-peer=spiffe://evil"}
		}),
			outcome: "Allowed.",
			want: []string{"The session id was chosen by the client (sessionSource: client); it is not authenticated.",
				"The parent session was ignored: this identity was never recorded in it.",
				"The call carried no session id, so its flow state is shared by every task of this agent.",
				"Ignored headers that no authenticated gateway set: x-cigua-route, x-cigua-peer."},
			mustNot: []string{"admin", "spiffe://evil"}},
		{name: "unknown session hit", e: toolCall(func(e *domain.DecisionEvent) {
			e.Action, e.Control, e.UnknownSession = domain.ActionRequireApproval, domain.ControlFlow, true
			e.FlowHits = []string{"unknown_session: mail/send in a session the guard has never seen, after this agent read untrusted content in another session (class egress)"}
		}),
			outcome: "Held for approval by information-flow control (flow mode approve).",
			want:    []string{"Call to mail/send in a session the guard has never seen, after this agent read untrusted content in another session (class egress)."},
			mustNot: []string{"The session is new to the guard"}},
		{name: "inspection label and coverage", e: domain.DecisionEvent{Kind: domain.KindInspection, Action: domain.ActionBlock, Control: domain.ControlDetector,
			Provenance: string(domain.ProvUntrusted), Detections: []domain.DetectionID{"CG-PI-003"}, CoverageStatus: "below-target"},
			outcome: "Blocked by detectors.",
			want: []string{"The content was labeled untrusted (a tool result, retrieved text, a file, another agent or extracted media): its values taint later tool calls in this session.",
				"Detection CG-PI-003 fired.", "The detector behind it is below its quality target, so weigh the result with that in mind (ADR-0018)."}},
		{name: "shadow disagreement", e: domain.DecisionEvent{Kind: domain.KindShadowDisagreement, Action: domain.ActionBlock, LiveAction: domain.ActionAllow,
			Detector: "pi-v4", Detections: []domain.DetectionID{"CG-PI-001"}},
			outcome: "Shadow detector pi-v4 would have decided block; the live decision was allow. A shadow never changes a verdict (ADR-0035).",
			mustNot: []string{"Detection CG-PI-001 fired"}},
		{name: "a2a delegated use", e: domain.DecisionEvent{Kind: domain.KindA2ADelegated, Action: domain.ActionAllow, Control: domain.ControlPolicy,
			Protocol: domain.ProtocolA2A, A2ADelegatedBy: "supervisors"},
			outcome: "Allowed: the AgentPolicy supervisors of another agent identity lists this agent as a delegate of its A2A contexts and tasks."},
		// B401: the approval control is named by who decides, so a hold
		// does not read "Held for approval by a person's approval".
		{name: "held by the approval control", e: toolCall(func(e *domain.DecisionEvent) {
			e.Action, e.Control = domain.ActionRequireApproval, domain.ControlApproval
		}),
			outcome: "Held for approval by an approver."},
		{name: "approval decided", e: domain.DecisionEvent{Kind: domain.KindApprovalDecided, Action: domain.ActionBlock, Actor: "oncall"},
			outcome: "An approver denied the call by oncall."},
		{name: "quarantine", e: domain.DecisionEvent{Kind: domain.KindQuarantined, Action: domain.ActionBlock, Actor: "secops"},
			outcome: "The agent was quarantined: its tool calls are blocked on every guard by secops."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Both shapes the callers pass: the presenter's map and the
			// same map after a JSON round trip (the console's).
			direct := Decision(tc.e)
			b, _ := json.Marshal(direct)
			var round map[string]any
			_ = json.Unmarshal(b, &round)
			for _, rec := range []map[string]any{direct, round} {
				x := Explain(rec)
				if x.Outcome != tc.outcome {
					t.Errorf("outcome = %q, want %q", x.Outcome, tc.outcome)
				}
				for _, w := range tc.want {
					if !slices.Contains(x.Why, w) {
						t.Errorf("missing %q in %q", w, x.Why)
					}
				}
				if tc.whyFirst != "" && (len(x.Why) == 0 || x.Why[0] != tc.whyFirst) {
					t.Errorf("first why = %q, want %q", x.Why, tc.whyFirst)
				}
				for _, l := range x.Lines() {
					for _, n := range tc.mustNot {
						if strings.Contains(l, n) {
							t.Errorf("line %q holds %q", l, n)
						}
					}
				}
			}
		})
	}
}

// A record page passes registry columns: strings, lists joined with ";".
func TestExplainRecordColumns(t *testing.T) {
	x := Explain(map[string]any{"detection": "CG-DLP-001", "category": "sensitive_data", "action": "redact", "coverage": "unmeasured"})
	if x.Outcome != "Redacted: detection CG-DLP-001 fired." {
		t.Errorf("outcome = %q", x.Outcome)
	}
	for _, w := range []string{"Category: sensitive data.", "The detector behind it has no Bench scorecard for this version (not measured)."} {
		if !slices.Contains(x.Why, w) {
			t.Errorf("missing %q in %q", w, x.Why)
		}
	}
	d := Explain(map[string]any{"kind": "tool_call", "action": "allow", "class": "read", "untrusted": "true", "tainted_arg": "a;b", "detection": "CG-AG-001"})
	if !slices.Contains(d.Why, "Detection CG-AG-001 fired.") {
		t.Errorf("a decision's detection column is its list: %q", d.Why)
	}
	if !slices.Contains(d.Why, `Arguments "a", "b" carry values seen in untrusted content; flow control checks only privileged and egress tools, and this one is read.`) {
		t.Errorf("columns: %q", d.Why)
	}
}

func TestReasonSentences(t *testing.T) {
	got := ReasonSentences("tool billing/refund requires human approval; flow control: argument x of a/b comes from untrusted content (class egress); ")
	want := []string{"tool billing/refund requires human approval", "flow control: argument x of a/b comes from untrusted content (class egress)"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}

func TestRenderDecisionsExplain(t *testing.T) {
	e := toolCall(func(e *domain.DecisionEvent) {
		e.Action, e.Control, e.FlowHits = domain.ActionRequireApproval, domain.ControlFlow, []string{"argument to of mail/send comes from untrusted content (class egress)"}
	})
	b, ct, err := RenderDecisions(app.DecisionFields(), []domain.DecisionEvent{e}, "explain", nil)
	if err != nil || ct != "text/plain" {
		t.Fatalf("explain: %v %s", err, ct)
	}
	want := "2026-12-07T10:00:00Z  tool_call  require_approval  spiffe://acme/bot  mail/send  d1\n" +
		"  Held for approval by information-flow control (flow mode approve).\n" +
		"  Argument \"to\" of mail/send comes from untrusted content (class egress).\n"
	if string(b) != want {
		t.Errorf("got\n%s\nwant\n%s", b, want)
	}
}

func TestDecisionShadowFields(t *testing.T) {
	m := Decision(domain.DecisionEvent{Kind: domain.KindShadowDisagreement, Action: domain.ActionBlock, LiveAction: domain.ActionAllow, Detector: "pi-v4"})
	if m["detector"] != "pi-v4" || m["live_action"] != "allow" {
		t.Errorf("shadow fields: %v", m)
	}
	if _, ok := Decision(domain.DecisionEvent{Kind: domain.KindToolCall})["live_action"]; ok {
		t.Error("live_action on a tool call")
	}
}

// The presenter spells the provenance labels itself (only the core names
// the label type); they must stay the core's values.
func TestProvenanceLabelsMatchTheCore(t *testing.T) {
	for _, p := range []domain.Provenance{domain.ProvTrusted, domain.ProvUser, domain.ProvModel, domain.ProvUntrusted} {
		if _, ok := provenanceLabels[string(p)]; !ok {
			t.Errorf("no sentence for provenance %q", p)
		}
	}
	if len(provenanceLabels) != 4 {
		t.Errorf("provenanceLabels has labels the core does not: %v", provenanceLabels)
	}
}
