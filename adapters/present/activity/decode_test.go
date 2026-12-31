package activity

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

func TestDecodeDecisionReadsWhatDecisionWrites(t *testing.T) {
	want := domain.DecisionEvent{ID: "d-1", Time: time.Date(2030, 1, 2, 3, 4, 5, 6, time.UTC), Kind: domain.KindToolCall, Action: domain.ActionRequireApproval,
		Control: domain.ControlFlow, RequestID: "r", Session: "s", Agent: "spiffe://a/ns/b/sa/c", Route: "chat", Direction: domain.DirectionToolCall,
		Server: "billing", Tool: "refund", ToolClass: domain.ClassPrivileged, Untrusted: true, TaintedArgs: []string{"account"}, FlowHits: []string{"h"},
		SessionSource: domain.SessionFromGateway, ApprovalID: "ap-1", Detections: []domain.DetectionID{"CG-PI-003"}, Reasons: []string{"why"}, Actor: "k", DecidedBy: "amy"}
	b, _ := json.Marshal(Decision(want))
	got, err := DecodeDecision(b)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, %v", got, err)
	}
	insp := domain.DecisionEvent{ID: "d-2", Kind: domain.KindInspection, Provenance: "untrusted", Time: want.Time}
	b2, _ := json.Marshal(Decision(insp))
	all, err := DecodeDecisions([]byte(string(b) + "\n\n" + string(b2) + "\n"))
	if err != nil || len(all) != 2 || all[1].Provenance != "untrusted" {
		t.Fatalf("lines: %+v, %v", all, err)
	}
	for _, bad := range []string{`{`, `{"id":"x"}`, `{"id":"x","kind":"tool_call","action":"nope"}`, `{"id":"x","kind":"tool_call","action":"allow","time":"yesterday"}`} {
		if _, err := DecodeDecision([]byte(bad)); err == nil {
			t.Errorf("DecodeDecision(%s) passed", bad)
		}
	}
	if _, err := DecodeDecisions([]byte(string(b) + "\n{")); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("a bad line: %v", err)
	}
}
