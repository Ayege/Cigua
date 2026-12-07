package guard

import (
	"context"
	"slices"
	"testing"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports/fakes"
)

type eventSink struct{ events []domain.DecisionEvent }

func (s *eventSink) PublishDecisions(_ context.Context, es ...domain.DecisionEvent) error {
	s.events = append(s.events, es...)
	return nil
}

// ADR-0043 decision 3: Meta.Untrusted (headers the ext_proc server did not
// read) reaches every decision event of the request: the inspections, an
// MCP tool call decided by policy, and one no policy covers.
func TestUntrustedHeadersAreRecordedInDecisions(t *testing.T) {
	in := []string{"x-cigua-peer=trusted", "x-cigua-route=admin"}
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{"q":"x"}}}`
	for _, covered := range []bool{true, false} {
		e, _ := newEngine(t)
		sink := &eventSink{}
		log := &app.DecisionLog{Publisher: sink, Clock: fakes.Clock{}, IDs: &fakes.IDGen{}}
		e.Inspect.Decisions, e.ToolCalls.Decisions = log, log
		e.AgentPolicy = func(string) (domain.AgentPolicy, bool) { return domain.AgentPolicy{Name: "p"}, covered }
		e.RequireAgentPolicy = true
		e.Request(context.Background(), Meta{Path: "/mcp", Agent: "spiffe://acme.dev/a", Untrusted: in}, []byte(call))
		e.Request(context.Background(), Meta{Path: "/v1/chat/completions", Untrusted: in}, []byte(`{"messages":[{"role":"user","content":"hi"}]}`))
		kinds := map[domain.DecisionKind]bool{}
		for _, ev := range sink.events {
			kinds[ev.Kind] = true
			if !slices.Equal(ev.UntrustedInputs, in) {
				t.Fatalf("covered=%v %s event: untrusted inputs %q, want %q", covered, ev.Kind, ev.UntrustedInputs, in)
			}
		}
		if !kinds[domain.KindToolCall] || !kinds[domain.KindInspection] {
			t.Fatalf("covered=%v: events %v", covered, kinds)
		}
	}
}
