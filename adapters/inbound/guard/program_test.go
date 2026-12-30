package guard

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

// The arguments that the agent's policy says hold a program reach the
// detectors with the call: from the policy only, for the tools it names, and
// never with text that is no tool call.
func TestProgramArgumentsOfThePolicy(t *testing.T) {
	const (
		mcp  = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"NAME","arguments":{"body":"x = 1"},"program_arguments":"q"}}`
		chat = `{"choices":[{"message":{"content":"text","tool_calls":[{"id":"1","type":"function","function":{"name":"lookup","arguments":"{}"}},{"id":"2","type":"function","function":{"name":"run","arguments":"{\"body\":\"x = 1\"}"}}]}}]}`
	)
	named := func(tool string) []byte { return []byte(strings.Replace(mcp, "NAME", tool, 1)) }
	policy := domain.AgentPolicy{Name: "p", ToolClasses: []domain.ToolClass{
		{Server: "lab", Tool: "run", Class: domain.ClassPrivileged, ProgramArguments: []string{"body"}},
		{Tool: "run", Class: domain.ClassPrivileged, ProgramArguments: []string{"cell"}},
	}}
	for name, tc := range map[string]struct {
		do      func(e *Engine)
		covered bool
		want    []string
	}{
		"an MCP call to the server": {func(e *Engine) { e.Request(t.Context(), Meta{Path: "/mcp", Peer: "lab"}, named("run")) }, true, []string{"body"}},
		"to another server":         {func(e *Engine) { e.Request(t.Context(), Meta{Path: "/mcp", Peer: "x"}, named("run")) }, true, []string{"cell"}},
		"another tool":              {func(e *Engine) { e.Request(t.Context(), Meta{Path: "/mcp", Peer: "lab"}, named("runs")) }, true, nil},
		"no policy":                 {func(e *Engine) { e.Request(t.Context(), Meta{Path: "/mcp", Peer: "lab"}, named("run")) }, false, nil},
		"the second call of a reply": {func(e *Engine) {
			e.Response(t.Context(), Meta{Path: "/v1/chat/completions"}, DetectFormat("/v1/chat/completions", []byte(chat)), "application/json", []byte(chat))
		}, true, []string{"cell"}},
	} {
		var got []string
		seen := false
		e, _ := newEngine(t)
		e.Inspect.Detectors = &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "x"}}, Funcs: map[string]fakes.DetectorFunc{"x": func(_ context.Context, c domain.Content) (ports.DetectResult, error) {
			if c.Direction == domain.DirectionToolCall {
				got, seen = c.ProgramArguments, true
			} else if c.ProgramArguments != nil {
				t.Errorf("%s: %s has program arguments", name, c.Direction)
			}
			return ports.DetectResult{}, nil
		}}}
		e.AgentPolicy = func(string) (domain.AgentPolicy, bool) { return policy, tc.covered }
		tc.do(e)
		if !seen || !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q (inspected %v), want %q", name, got, seen, tc.want)
		}
	}
}
