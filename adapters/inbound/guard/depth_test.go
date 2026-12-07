package guard

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

// nest wraps leaf in n arrays: n levels of nesting.
func nest(n int, leaf string) string {
	return strings.Repeat("[", n) + leaf + strings.Repeat("]", n)
}

// B151 (SEC-04): a JSON document nested deeper than MaxJSONDepth (128) is
// refused whatever the failure mode, wherever it appears: the guard cannot
// walk it, and a body it cannot inspect is never forwarded (SEC-01). Depth
// counts objects and arrays; brackets inside strings do not count.
func TestJSONDepthBudget(t *testing.T) {
	chat := "/v1/chat/completions"
	// The outer object is level 1, so nest(127) inside it is level 128.
	chatBody := func(levels int) string {
		return `{"messages":[{"role":"user","content":"hi"}],"x":` + nest(levels-1, "1") + `}`
	}
	sse, nd := "text/event-stream", "application/x-ndjson"
	cases := []struct {
		name     string
		response bool
		path, ct string
		format   Format
		body     string
		want     domain.Action
		status   int
	}{
		{"request at the budget", false, chat, "", "", chatBody(128), domain.ActionAllow, 0},
		{"request over the budget", false, chat, "", "", chatBody(129), domain.ActionBlock, http.StatusBadRequest},
		{"unknown JSON API over the budget is not read as text", false, "/api/x", "", "", `{"a":` + nest(128, `"hi"`) + `}`, domain.ActionBlock, http.StatusBadRequest},
		{"MCP arguments object over the budget", false, "/mcp", "", "",
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{"q":` + nest(126, "1") + `}}}`, domain.ActionBlock, http.StatusBadRequest},
		{"MCP arguments string over the budget", false, "/mcp", "", "",
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":"{\"q\":` + nest(128, "1") + `}"}}`, domain.ActionBlock, http.StatusBadRequest},
		{"brackets inside a string do not count", false, chat, "", "",
			`{"messages":[{"role":"user","content":"` + strings.Repeat("[{", 300) + `"}]}`, domain.ActionAllow, 0},
		{"reply at the budget", true, chat, "application/json", FormatChatCompletions, `{"choices":[],"x":` + nest(127, "1") + `}`, domain.ActionAllow, 0},
		{"reply over the budget", true, chat, "application/json", FormatChatCompletions, `{"choices":[],"x":` + nest(128, "1") + `}`, domain.ActionBlock, http.StatusBadGateway},
		{"SSE event over the budget", true, chat, sse, FormatChatCompletions, "data: " + nest(129, "1") + "\n\n", domain.ActionBlock, http.StatusBadGateway},
		{"NDJSON line over the budget", true, "/api/chat", nd, FormatJSON, `{"a":1}` + "\n" + nest(129, "1") + "\n", domain.ActionBlock, http.StatusBadGateway},
		{"tool-call arguments string over the budget in a reply", true, chat, "application/json", FormatChatCompletions,
			`{"choices":[{"message":{"tool_calls":[{"id":"1","type":"function","function":{"name":"lookup","arguments":"` + nest(129, "1") + `"}}]}}]}`, domain.ActionBlock, http.StatusBadGateway},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, _ := newEngine(t)
			var out Outcome
			if c.response {
				out = e.Response(context.Background(), Meta{Path: c.path}, c.format, c.ct, []byte(c.body))
			} else {
				out = e.Request(context.Background(), Meta{Path: c.path}, []byte(c.body))
			}
			if out.Action != c.want {
				t.Fatalf("action %v, want %v (%v)", out.Action, c.want, out.Reasons)
			}
			if c.status == 0 {
				return
			}
			if out.Status != c.status || !strings.Contains(strings.Join(out.Reasons, " "), "nested deeper than 128 levels") {
				t.Fatalf("status %d reasons %v, want %d and the depth budget as the reason", out.Status, out.Reasons, c.status)
			}
		})
	}
}

// B151: the budget holds whatever the profile's failure mode: open does not
// let an uninspectable body through.
func TestJSONDepthBudgetIgnoresFailOpen(t *testing.T) {
	e, _ := newEngine(t)
	e.Profile = func(string) domain.Profile {
		p := domain.DefaultProfile()
		p.FailureModes = map[domain.Direction]domain.FailureMode{domain.DirectionPrompt: domain.FailOpen}
		return p
	}
	out := e.Request(context.Background(), Meta{Path: "/v1/chat/completions"}, []byte(`{"messages":[],"x":`+nest(200, `"`+inj+`"`)+`}`))
	if out.Action != domain.ActionBlock {
		t.Fatalf("action %v, want block (%v)", out.Action, out.Reasons)
	}
}
