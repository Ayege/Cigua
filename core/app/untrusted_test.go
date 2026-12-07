package app

import (
	"context"
	"slices"
	"testing"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
)

// ADR-0043 decision 3: request headers the guard did not read (a client's
// x-cigua-route or x-cigua-peer, identity headers from a peer that is not
// the authenticated gateway) are recorded in the decision events of the
// inspection and of the tool call, and nothing matches them.
func TestDecisionEventsRecordUntrustedInputs(t *testing.T) {
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{
		RuleRuntimeDecision: runtimePolicy,
		RuleToolCall:        func(map[string]any) domain.Decision { return domain.Decision{Action: domain.ActionAllow} },
	}}
	uc, _ := newInspect(t, &fakes.Detectors{}, pol)
	sink := &decisionSink{}
	log := &DecisionLog{Publisher: sink, Clock: fakes.Clock{T: t0}, IDs: &fakes.IDGen{}}
	uc.Decisions = log
	in := []string{"x-cigua-peer=trusted", "x-cigua-route=admin"}
	ctx := context.Background()
	if _, err := uc.Inspect(ctx, domain.DefaultProfile(), domain.Content{Direction: domain.DirectionPrompt, Body: []byte("hello"), UntrustedInputs: in}); err != nil {
		t.Fatal(err)
	}
	tools := &DecideToolCall{Policy: pol, Inspect: uc, Decisions: log}
	if _, err := tools.Decide(ctx, domain.DefaultProfile(), domain.AgentPolicy{Name: "p"},
		domain.ToolCall{Agent: "spiffe://acme.dev/a", Tool: "lookup", Arguments: map[string]any{}, UntrustedInputs: in}); err != nil {
		t.Fatal(err)
	}
	// The prompt's inspection, the argument inspection and the tool call.
	if len(sink.events) != 3 {
		t.Fatalf("%d events", len(sink.events))
	}
	for _, e := range sink.events {
		if !slices.Equal(e.UntrustedInputs, in) {
			t.Fatalf("%s event: untrusted inputs %q, want %q", e.Kind, e.UntrustedInputs, in)
		}
	}
}
