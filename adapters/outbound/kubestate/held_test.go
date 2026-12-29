package kubestate

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/present/activity"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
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

// In a rolling upgrade a replica that does not know the annotation can write
// an approval back without it. The approval still covers its own call and no
// other, and shows that no detail was recorded. What the detail masked is then
// shown as it is stored.
func TestApprovalSurvivesAnUpdateByAnOlderReplica(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	uc := &app.ApproveToolCalls{Store: st, Clock: fakes.Clock{T: time.Date(2026, 1, 15, 14, 0, 0, 0, time.UTC)}, IDs: &fakes.IDGen{}}
	call := domain.ToolCall{Agent: "a", Server: "pay", Tool: "send", Session: "s1", Arguments: map[string]any{"to": "bob", "card": "4111"}}
	held := &domain.HoldDetail{Event: domain.DecisionEvent{Kind: domain.KindToolCall, Action: domain.ActionRequireApproval}, Sensitive: []string{"card"}}
	a, err := uc.Request(ctx, call, "held by policy", held)
	if err != nil {
		t.Fatal(err)
	}
	stored := func() domain.Approval {
		got, ok, err := st.Get(ctx, a.ID)
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		return got
	}
	older := stored()
	if older.ShownArguments()["card"] != domain.MaskedValue {
		t.Fatal("the detail does not mask before the older write")
	}
	// What the older code writes is what this code writes for no detail.
	older.Held = nil
	if err := st.Update(ctx, older); err != nil {
		t.Fatal(err)
	}

	got := stored()
	if v := activity.Hold(got); got.Held != nil || v.Recorded || len(v.Why) == 0 {
		t.Fatalf("after the older write: held %+v, view %+v", got.Held, v)
	}
	if got.CallHash != app.CallHash(call) || got.ShownArguments()["card"] != "4111" {
		t.Fatalf("after the older write: hash %s, arguments %v", got.CallHash, got.ShownArguments())
	}
	if _, err := uc.Decide(ctx, a.ID, true, "reviewer", ""); err != nil {
		t.Fatal(err)
	}
	other, elsewhere := call, call
	other.Arguments = map[string]any{"to": "mallory", "card": "4111"}
	elsewhere.Session = "s2"
	for _, c := range []domain.ToolCall{other, elsewhere} {
		if ok, _, err := uc.Consume(ctx, c); ok || err != nil {
			t.Fatal("another call used the approval", c, err)
		}
	}
	if ok, id, err := uc.Consume(ctx, call); !ok || id != a.ID || err != nil {
		t.Fatal("the held call did not use its approval", ok, id, err)
	}
	if ok, _, _ := uc.Consume(ctx, call); ok {
		t.Fatal("the approval was used twice")
	}
}
