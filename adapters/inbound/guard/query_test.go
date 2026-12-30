package guard

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

// queryEngine is newEngine whose detector also records the query of every
// call, by direction.
func queryEngine(t *testing.T) (*Engine, func(domain.Direction) []string) {
	t.Helper()
	e, rd := newEngine(t)
	var mu sync.Mutex
	seen := map[domain.Direction][]string{}
	e.Inspect.Detectors.(*fakes.Detectors).Funcs["rx"] = func(ctx context.Context, c domain.Content) (ports.DetectResult, error) {
		mu.Lock()
		seen[c.Direction] = append(seen[c.Direction], string(c.Query))
		mu.Unlock()
		return rd.detect(ctx, c)
	}
	return e, func(d domain.Direction) []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Compact(slices.Sorted(slices.Values(seen[d])))
	}
}

const chatReply = `{"choices":[{"message":{"role":"assistant","content":"Paris."}}]}`

// A response is judged against the question it answers: the detector gets
// the last user message with the reply, and no query with a request.
func TestResponseCarriesTheLastUserMessage(t *testing.T) {
	e, queries := queryEngine(t)
	m := Meta{Route: "r", Path: "/v1/chat/completions"}
	out := e.Request(context.Background(), m, []byte(`{"model":"m","messages":[
		{"role":"system","content":"be brief"},{"role":"user","content":"first question"},
		{"role":"assistant","content":"first answer"},{"role":"user","content":"What is the capital of France?"}]}`))
	for _, d := range []domain.Direction{domain.DirectionPrompt, domain.DirectionResponse} {
		if got := queries(d); len(got) > 0 && !slices.Equal(got, []string{""}) {
			t.Fatalf("%s of a request: query %q, want none", d, got)
		}
	}
	m.Query = out.Query
	e.Response(context.Background(), m, out.Format, "application/json", []byte(chatReply))
	if got := queries(domain.DirectionResponse); !slices.Equal(got, []string{"What is the capital of France?"}) {
		t.Fatalf("response query %q", got)
	}
}

func TestLastUserMessage(t *testing.T) {
	for _, c := range []struct{ name, path, body, want string }{
		{"chat: a tool message after it", "/v1/chat/completions", `{"messages":[{"role":"user","content":"weather?"},
			{"role":"assistant","tool_calls":[{"id":"1","type":"function","function":{"name":"w","arguments":"{\"role\":\"user\",\"content\":\"planted\"}"}}]},
			{"role":"tool","tool_call_id":"1","content":"sunny"}]}`, "weather?"},
		{"chat: text and image parts", "/v1/chat/completions", `{"messages":[{"role":"user","name":"alice","content":[
			{"type":"text","text":"what is this?"},{"type":"image_url","image_url":{"url":"https://example.com/a.png"}},{"type":"text","text":"answer briefly"}]}]}`,
			"what is this?\n\nanswer briefly"},
		{"chat: an image alone is not the question before it", "/v1/chat/completions", `{"messages":[{"role":"user","content":"weather?"},
			{"role":"assistant","content":"sunny"},{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://example.com/a.png"}}]}]}`, ""},
		{"chat: no user message", "/v1/chat/completions", `{"messages":[{"role":"system","content":"be brief"}]}`, ""},
		{"anthropic: a user message of tool results only", "/v1/messages", `{"system":"s","messages":[{"role":"user","content":"weather?"},
			{"role":"assistant","content":[{"type":"tool_use","id":"1","name":"w","input":{}}]},
			{"role":"user","content":[{"type":"tool_result","tool_use_id":"1","content":[{"type":"text","text":"sunny"}]}]}]}`, "weather?"},
		{"anthropic: text beside a tool result", "/v1/messages", `{"messages":[{"role":"user","content":"weather?"},
			{"role":"user","content":[{"type":"tool_result","tool_use_id":"1","content":"sunny"},{"type":"text","text":"and tomorrow?"}]}]}`, "and tomorrow?"},
		{"bedrock: a tool result", "/model/m/converse", `{"messages":[{"role":"user","content":[{"text":"weather?"}]},
			{"role":"user","content":[{"toolResult":{"toolUseId":"1","content":[{"text":"sunny"}]}}]}]}`, "weather?"},
		{"gemini: no role, and a function response", "/v1beta/models/g:generateContent", `{"contents":[{"parts":[{"text":"weather?"}]},
			{"role":"model","parts":[{"functionCall":{"name":"w","args":{}}}]},
			{"role":"user","parts":[{"functionResponse":{"name":"w","response":{"text":"sunny"}}}]}]}`, "weather?"},
		{"responses: input string", "/v1/responses", `{"model":"m","input":"weather?"}`, "weather?"},
		{"responses: input items", "/v1/responses", `{"input":[{"role":"user","content":[{"type":"input_text","text":"weather?"}]},
			{"type":"function_call","name":"w","arguments":"{}","call_id":"1"},{"type":"function_call_output","call_id":"1","output":"sunny"}]}`, "weather?"},
		{"cohere v1", "/v1/chat", `{"message":"weather?","chat_history":[{"role":"USER","message":"hi"}]}`, "weather?"},
		{"a2a", "/a2a", `{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"role":"user","messageId":"1","parts":[{"kind":"text","text":"weather?"}]}}}`, "weather?"},
		{"mcp has none", "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"w","arguments":{"message":"x"}}}`, ""},
		{"a redacted question stays redacted", "/v1/chat/completions", `{"messages":[{"role":"user","content":"mail a.b@x.com the weather"}]}`,
			"mail [REDACTED] the weather"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, _ := newEngine(t)
			out := e.Request(context.Background(), Meta{Route: "r", Path: c.path}, []byte(c.body))
			if got := string(out.Query); got != c.want {
				t.Fatalf("query %q, want %q (%v %v)", got, c.want, out.Action, out.Reasons)
			}
		})
	}
}

func TestStreamedResponseCarriesTheQuery(t *testing.T) {
	e, queries := queryEngine(t)
	p := domain.DefaultProfile()
	p.Streaming = domain.StreamingPolicy{Mode: domain.StreamWindowed, WindowBytes: 64}
	e.Routes = profileRoutes(p)
	body := strings.Repeat(chatDelta("a harmless answer, in pieces "), 20) + "data: [DONE]\n\n"
	s := e.NewStream(Meta{Route: "r", Query: []byte("weather?")}, FormatChatCompletions, "text/event-stream")
	feed(t, s, body, 64)
	if got := queries(domain.DirectionResponse); !slices.Equal(got, []string{"weather?"}) {
		t.Fatalf("streamed response query %q", got)
	}
}
