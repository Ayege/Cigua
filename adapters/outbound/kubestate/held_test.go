package kubestate

import (
	"reflect"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

func TestApprovalKeepsWhyItWasHeld(t *testing.T) {
	held := &domain.HoldDetail{
		Event:     domain.DecisionEvent{Kind: domain.KindToolCall, Action: domain.ActionRequireApproval, Control: domain.ControlFlow, ToolClass: domain.ClassEgress},
		Arguments: []domain.ArgSource{{Name: "to", Sources: []domain.ContentSource{{Kind: domain.SourceToolResult, Tool: "fetch", CallID: "c1", Order: 1}}}},
		Sensitive: []string{"card"},
	}
	cr, err := fromApproval(domain.Approval{ID: "a", Held: held}, "ns")
	if err != nil {
		t.Fatal(err)
	}
	if got := toApproval(cr).Held; !reflect.DeepEqual(got, held) {
		t.Fatalf("read back %+v", got)
	}

	// A resource written before the detail was kept.
	cr.Annotations = nil
	if a := toApproval(cr); a.Held != nil {
		t.Fatalf("an older resource has a detail: %+v", a.Held)
	}
	// What cannot be read, or kept, masks every argument.
	for _, s := range []string{"{", `"` + strings.Repeat("x", maxHeldAnnotation) + `"`} {
		cr.Annotations = map[string]string{annotationHeld: s}
		a := toApproval(cr)
		a.Arguments = map[string]any{"card": "4111"}
		if a.ShownArguments()["card"] != domain.MaskedValue {
			t.Fatalf("an unreadable detail shows the arguments: %.20s", s)
		}
	}
	big := &domain.HoldDetail{Event: domain.DecisionEvent{Kind: domain.KindToolCall, Reasons: []string{strings.Repeat("x", maxHeldAnnotation)}}}
	if s := heldAnnotation(big); len(s) > 2000 || !strings.Contains(s, `"sensitive_all":true`) {
		t.Fatalf("an oversized detail: %.100s", s)
	}
}
