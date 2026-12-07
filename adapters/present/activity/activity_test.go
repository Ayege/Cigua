package activity

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

func TestDecisionAndColumns(t *testing.T) {
	e := domain.DecisionEvent{ID: "d1", Time: time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC), Kind: domain.KindToolCall, Action: domain.ActionBlock,
		Control: "flow", Agent: "spiffe://a/b", Tool: "send_email", TaintedArgs: []string{"to"}, Detections: []domain.DetectionID{"CG-AG-001"}, ArgsDigest: "sha256:ab"}
	m := Decision(e)
	if m["tool"] != "send_email" || m["action"] != "block" || m["session"] != nil || m["untrusted"] != nil || m["untrusted_inputs"] != nil {
		t.Fatalf("%v", m)
	}
	// ADR-0043: headers the guard did not read are shown as untrusted inputs.
	e2 := e
	e2.UntrustedInputs = []string{"x-cigua-peer=trusted"}
	if got, _ := Decision(e2)["untrusted_inputs"].([]string); len(got) != 1 || got[0] != "x-cigua-peer=trusted" {
		t.Fatalf("untrusted_inputs: %v", Decision(e2))
	}
	var b bytes.Buffer
	fs := app.DecisionFields()
	if err := CSV(&b, fs, []domain.DecisionEvent{e, {ID: "d2", Time: e.Time, Tool: "=cmd()"}}, []string{"tool", "detection", "tainted_arg"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "send_email,CG-AG-001,to") || !strings.Contains(b.String(), "'=cmd()") {
		t.Fatalf("csv: %q", b.String())
	}
	b.Reset()
	if err := Table(&b, fs, []domain.DecisionEvent{e}, DefaultColumns["decisions"]); err != nil || !strings.Contains(b.String(), "KIND") {
		t.Fatalf("table: %v %q", err, b.String())
	}
	if _, _, err := Columns(fs, nil, []string{"nope"}); err == nil {
		t.Fatal("unknown columns are refused")
	}
}
