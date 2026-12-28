package events

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

func TestDecisionLinesWriteWhatWasNotAllowed(t *testing.T) {
	var buf bytes.Buffer
	d := &DecisionLines{W: &buf}
	err := d.PublishDecisions(context.Background(),
		domain.DecisionEvent{ID: "1", Kind: domain.KindInspection, Action: domain.ActionAllow},
		domain.DecisionEvent{ID: "2", Kind: domain.KindShadowDisagreement, Action: domain.ActionBlock},
		domain.DecisionEvent{ID: "3", Time: time.Unix(0, 0), Kind: domain.KindToolCall, Action: domain.ActionBlock, Control: domain.ControlFlow,
			RequestID: "q", Route: "r", Tool: "send\nmail", Detections: []domain.DetectionID{"CG-AG-001"}, Reasons: []string{"untrusted"},
			Destinations: []string{"secret-destination"}, UntrustedInputs: []string{"x-cigua-route=secret-header"}},
		domain.DecisionEvent{ID: "4", Kind: domain.KindInspection, Action: domain.ActionRedact})
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d lines, want the block and the redaction:\n%s", len(lines), buf.String())
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &got); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{"msg": "decision", "id": "3", "action": "block", "control": "flow", "request_id": "q", "route": "r", "tool": "send\nmail"} {
		if got[k] != want {
			t.Errorf("%s = %v, want %q", k, got[k], want)
		}
	}
	if strings.Contains(buf.String(), "secret-") {
		t.Errorf("destinations and headers do not belong in the log: %s", buf.String())
	}
}
