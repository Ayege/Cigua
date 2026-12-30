package activity

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

func heldApproval() domain.Approval {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	name := "to\u202e</script>" + strings.Repeat("x", 500)
	src := domain.ContentSource{Kind: domain.SourceToolResult, Tool: "fetch\x1b_page", CallID: "call_1", Time: at, Order: 2}
	mark := src
	mark.Finding, mark.Detector = "CG-PI-003", "guard-model"
	return domain.Approval{Arguments: map[string]any{"card": "4111111111111111"}, Held: &domain.HoldDetail{
		Event: domain.DecisionEvent{Kind: domain.KindToolCall, Action: domain.ActionRequireApproval, Control: domain.ControlFlow,
			ToolClass: domain.ClassEgress, FlowMode: domain.FlowApprove, Destinations: []string{"4111111111111111"},
			Reasons: []string{"sends data to 4111111111111111\u202e"}},
		Arguments: []domain.ArgSource{{Name: name, Sources: []domain.ContentSource{src}}},
		Flagged:   []domain.ContentSource{mark}, Sensitive: []string{"card"},
	}}
}

func TestHoldSaysWhereValuesCameFromAsSafeText(t *testing.T) {
	v := Hold(heldApproval())
	all := strings.Join(append(append([]string{v.Outcome, v.Rule, v.Effect}, v.Why...), v.Flagged...), "\n")
	for _, a := range v.Args {
		all += "\n" + a.Name + "\n" + strings.Join(a.Sources, "\n")
	}
	for _, want := range []string{"Held for approval by information-flow control (flow mode approve).",
		`A result of tool "fetch\x1b_page"; call id "call_1", first seen 2026-01-02 03:04:05 UTC, source 2 of this session.`,
		`CG-PI-003 (detector "guard-model") flagged content of a result of tool`,
		"Information-flow control, flow mode approve, taint matching.", "send its arguments out", `\u202e`, "(cut)"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in\n%s", want, all)
		}
	}
	for _, bad := range []string{"4111111111111111", "\u202e", "\x1b", strings.Repeat("x", 100)} {
		if strings.Contains(all, bad) {
			t.Errorf("shows %q in\n%s", bad, all)
		}
	}
}

func TestMaskedValueIsNotQuotedInTheReason(t *testing.T) {
	a := heldApproval()
	if got := a.ShownText("sends data to 4111111111111111"); got != "sends data to "+domain.MaskedValue {
		t.Fatalf("got %q", got)
	}
}

// The record page and the CLI read the same sentences: a name with a space or
// a control character is quoted there too.
func TestExplainSpellsOutNamesFromTheTraffic(t *testing.T) {
	got := Explain(map[string]any{"flow_hits": []string{"argument to\u202e whom of mail/send comes from untrusted content"},
		"reasons": []string{"denied \x1b[2J"}}).Why
	want := []string{`Argument "to\u202e whom" of mail/send comes from untrusted content.`, `Denied \x1b[2J.`}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q", got)
	}
}

func TestHoldWithoutDetail(t *testing.T) {
	v := Hold(domain.Approval{Reason: "a; b"})
	if v.Recorded || len(v.Why) != 2 || len(v.Args) != 0 || v.Effect != "" {
		t.Fatalf("got %+v", v)
	}
}

func TestHoldSaysAWrittenFileAndWhereItCameFrom(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	from := domain.ContentSource{Kind: domain.SourceToolResult, Tool: "search", CallID: "call_1", Time: at, Order: 1}
	written := domain.ContentSource{Kind: domain.SourceWritten, Tool: "download\u202e_file", RequestID: "r2", Time: at, Order: 2,
		From: []domain.ContentSource{from}}
	bare := written
	bare.From = nil
	v := Hold(domain.Approval{Held: &domain.HoldDetail{Event: domain.DecisionEvent{Kind: domain.KindToolCall},
		Arguments: []domain.ArgSource{{Name: "command", Sources: []domain.ContentSource{written}}, {Name: "script", Sources: []domain.ContentSource{bare}}}}})
	const named = `An earlier call of tool "download\u202e_file" was to write what this names; request "r2", at 2026-01-02 03:04:05 UTC, source 2 of this session.`
	want := [][]string{
		{named, `That call's values came from a result of tool "search"; call id "call_1", first seen 2026-01-02 03:04:05 UTC, source 1 of this session.`},
		{named, "No source was recorded for what that call wrote."},
	}
	for i, a := range v.Args {
		if !slices.Equal(a.Sources, want[i]) || a.NoSource != "" {
			t.Errorf("%s: %q", a.Name, a.Sources)
		}
	}
}

// An argument without a source says why none was recorded, from the facts the
// decision kept.
func TestHoldSaysWhyThereIsNoSource(t *testing.T) {
	hold := func(e domain.DecisionEvent, name string) string {
		e.Kind = domain.KindToolCall
		v := Hold(domain.Approval{Held: &domain.HoldDetail{Event: e, Arguments: []domain.ArgSource{{Name: name}}}})
		return v.Args[0].NoSource
	}
	a := []string{"a"}
	for want, got := range map[string]string{
		"untrusted content carries this value":           hold(domain.DecisionEvent{TaintedArgs: a}, "a"),
		"nothing the user or a trusted instruction said": hold(domain.DecisionEvent{UnexplainedArgs: a, FlowMatch: domain.FlowMatchExplained}, "a"),
		"nothing the user or a trusted instruction":      hold(domain.DecisionEvent{UnsourcedIDs: a}, "a"),
		"outside the egress allow list":                  hold(domain.DecisionEvent{UnexplainedArgs: a, OffAllowlist: []string{"evil.example"}}, "a"),
		"flow state is full":                             hold(domain.DecisionEvent{TaintedArgs: a, FlowSaturated: true}, "a"),
		"flow state could not be read":                   hold(domain.DecisionEvent{TaintedArgs: a, ProvenanceError: "lookup"}, "a"),
		"No source was recorded.":                        hold(domain.DecisionEvent{}, "a"),
	} {
		if !strings.HasPrefix(got, "No source was recorded") || !strings.Contains(got, want) {
			t.Errorf("want %q in %q", want, got)
		}
	}
}
