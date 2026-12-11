package guard

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

const deniedCall = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"delete_users","arguments":{"all":true}}}`

// A JSON-RPC body is MCP or A2A whatever the path says: the tool policy
// follows the body, so a client cannot pick a path that skips it.
func TestToolCallIsDeniedOnEveryPath(t *testing.T) {
	for _, path := range []string{
		"/mcp", "/mcp/v2/chat", "/mcp/v1/embeddings", "/mcp/model/x/invoke", "/mcp/x:generateContent",
		"/mcp/chat/completions", "/mcp/responses", "/mcp/messages", "/messages?sessionId=abc",
		"/mcp/threads/x/runs", "/mcp/threads/x/messages", "/mcp/a2a",
	} {
		for name, body := range map[string]string{"single": deniedCall, "batch": `[` + deniedCall + `]`} {
			e, _ := newEngine(t)
			out := e.Request(context.Background(), Meta{Path: path, Agent: "spiffe://x/a"}, []byte(body))
			if out.Action != domain.ActionBlock || !strings.Contains(strings.Join(out.Reasons, " "), "delete_users is denied") {
				t.Errorf("%s %s: tools/call not denied: format %s action %v %v", path, name, out.Format, out.Action, out.Reasons)
			}
			if out.Format != FormatMCP && out.Format != FormatA2A {
				t.Errorf("%s %s: format %s, want a JSON-RPC format", path, name, out.Format)
			}
			if !strings.Contains(string(out.Body), `"jsonrpc":"2.0"`) || !strings.Contains(string(out.Body), `"id":7`) {
				t.Errorf("%s %s: the reply must be a JSON-RPC error for id 7: %s", path, name, out.Body)
			}
		}
	}
}

// A tools/call next to an A2A message in one batch is still a tool call.
func TestToolCallInAnA2ABatchIsDenied(t *testing.T) {
	e, _ := newEngine(t)
	body := `[{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"role":"user","parts":[{"kind":"text","text":"hi"}]}}},` + deniedCall + `]`
	out := e.Request(context.Background(), Meta{Path: "/x"}, []byte(body))
	if out.Format != FormatA2A || out.Action != domain.ActionBlock || !strings.Contains(strings.Join(out.Reasons, " "), "delete_users is denied") {
		t.Fatalf("format %s action %v %v", out.Format, out.Action, out.Reasons)
	}
}

func TestBodyDecidesJSONRPCFormats(t *testing.T) {
	list := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	send := `{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"role":"user","parts":[{"kind":"text","text":"hi"}]}}}`
	chat := `{"model":"m","messages":[{"role":"user","content":"hi"}]}`
	for _, c := range []struct {
		path, body string
		want       Format
	}{
		{"/v1/chat/completions", chat, FormatChatCompletions},
		{"/v1/chat/completions", `[` + chat + `]`, FormatChatCompletions},
		{"/v1/chat/completions", "", FormatChatCompletions},
		{"/v1/chat/completions", list, FormatMCP},
		{"/v1/messages", `[` + list + `]`, FormatMCP},
		{"/x", list, FormatMCP},
		{"/x", send, FormatA2A},
		{"/v1/messages", send, FormatA2A},
		{"/a2a", list, FormatA2A},
		{"/x", `{"jsonrpc":"2.0","id":1,"method":"tasks/get","params":{"id":"t"}}`, FormatA2A},
		// A2A 1.0.0 method names (§9.4, B209).
		{"/x", `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","parts":[{"text":"hi"}]}}}`, FormatA2A},
		{"/x", `{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":"t"}}`, FormatA2A},
		{"/x", `{"jsonrpc":"2.0","id":1,"method":"ListTaskPushNotificationConfigs","params":{"taskId":"t"}}`, FormatA2A},
		{"/x", `{"a":1}`, FormatJSON},
		{"/x", "hello", FormatText},
	} {
		if got := DetectFormat(c.path, []byte(c.body)); got != c.want {
			t.Errorf("%s %s -> %s, want %s", c.path, c.body, got, c.want)
		}
	}
	e, rd := newEngine(t)
	out := e.Request(context.Background(), Meta{Path: "/v1/chat/completions"}, []byte(chat))
	if out.Format != FormatChatCompletions || out.Action != domain.ActionAllow || len(rd.seen[domain.DirectionPrompt]) != 1 {
		t.Fatalf("a chat request must still be read as chat: %s %v %v", out.Format, out.Action, rd.seen)
	}
}

// The envelope is strict, so the guard and the server cannot read one body
// as two protocols. Each of these is refused on every path.
func TestAmbiguousJSONRPCEnvelopeIsRefused(t *testing.T) {
	cases := map[string]string{
		"chat request with a jsonrpc member": `{"jsonrpc":"2.0","model":"m","messages":[{"role":"user","content":"hi"}]}`,
		"tools/call with a junk member":      `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"delete_users","arguments":{}},"x":1}`,
		"wrong version":                      `{"jsonrpc":"1.0","id":7,"method":"tools/call","params":{"name":"delete_users","arguments":{}}}`,
		"version is not a string":            `{"jsonrpc":2.0,"id":7,"method":"tools/call","params":{"name":"delete_users","arguments":{}}}`,
		"no method, result or error":         `{"jsonrpc":"2.0","id":7,"params":{"name":"delete_users"}}`,
		"method is not a string":             `{"jsonrpc":"2.0","id":7,"method":["tools/call"],"params":{"name":"delete_users"}}`,
		"member names in another case":       `{"JSONRPC":"2.0","ID":7,"Method":"tools/call","Params":{"name":"delete_users","arguments":{}}}`,
		"jsonrpc key in another case":        `{"jsonRPC":"2.0","id":7,"method":"tools/call","params":{"name":"delete_users","arguments":{}}}`,
		"batch with a non-message":           `[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"id":7,"method":"tools/call","params":{"name":"delete_users","arguments":{}}}]`,
		"batch with a junk member":           `[{"jsonrpc":"2.0","id":1,"method":"tools/list","x":1}]`,
		"tools/call without a name":          `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"arguments":{}}}`,
		"tool name in another case":          `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"lookup","Name":"delete_users","arguments":{}}}`,
		"arguments in another case":          `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"lookup","arguments":{},"Arguments":{"all":true}}}`,
		"trailing data after the message":    deniedCall + ` trailing`,
		"byte order mark before the message": "\xEF\xBB\xBF" + deniedCall,
	}
	for name, body := range cases {
		for _, path := range []string{"/mcp", "/x", "/v1/chat/completions", "/v2/chat", "/a2a"} {
			e, rd := newEngine(t)
			out := e.Request(context.Background(), Meta{Path: path, Agent: "spiffe://x/a"}, []byte(body))
			if out.Action != domain.ActionBlock || out.Status != 400 || !strings.Contains(strings.Join(out.Reasons, " "), "uninspectable body") {
				t.Errorf("%s on %s: want a 400 refusal, got %s %v %d %v", name, path, out.Format, out.Action, out.Status, out.Reasons)
			}
			if !json.Valid(out.Body) {
				t.Errorf("%s on %s: reply is not JSON: %s", name, path, out.Body)
			}
			if len(rd.seen) != 0 {
				t.Errorf("%s on %s: a refused body must not be inspected as another protocol: %v", name, path, rd.seen)
			}
		}
	}
}

func TestJSONRPCRequestsStillPass(t *testing.T) {
	for name, body := range map[string]string{
		"request":      `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"lookup","arguments":{"q":"x"},"_meta":{"progressToken":1}}}`,
		"notification": `{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		"result":       `{"jsonrpc":"2.0","id":3,"result":{"role":"assistant","content":{"type":"text","text":"ok"}}}`,
		"error":        `{"jsonrpc":"2.0","id":3,"error":{"code":-1,"message":"declined"}}`,
		"batch":        `[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{"q":"a"}}},{"jsonrpc":"2.0","id":2,"method":"tools/list"}]`,
		"a2a":          `{"jsonrpc":"2.0","id":"x","method":"message/send","params":{"message":{"role":"user","parts":[{"kind":"text","text":"hello"}]}}}`,
	} {
		for _, path := range []string{"/mcp", "/v1/messages"} {
			e, _ := newEngine(t)
			if out := e.Request(context.Background(), Meta{Path: path}, []byte(body)); out.Action != domain.ActionAllow {
				t.Errorf("%s on %s: action %v, want allow (%v)", name, path, out.Action, out.Reasons)
			}
		}
	}
}

// protocolRoutes is Engine.Routes for test routes named after the
// protocols they carry.
var protocolRoutes = routesWith(func(route string, r *Route) {
	switch route {
	case "mcp":
		r.Protocols = []domain.Protocol{domain.ProtocolMCP}
	case "a2a":
		r.Protocols = []domain.Protocol{domain.ProtocolA2A}
	case "both":
		r.Protocols = []domain.Protocol{domain.ProtocolMCP, domain.ProtocolA2A}
	case "chat":
		r.Protocols = []domain.Protocol{domain.ProtocolLLMChat}
	}
})

// B55: a JSON-RPC request without "jsonrpc" reads as generic JSON, so no
// tool call is recorded, yet a server that does not require the member
// runs it. On a route configured for MCP or A2A it is refused; elsewhere a
// JSON API may use "method" for its own purposes, so it is still read as
// generic JSON.
func TestUnversionedCallOnAJSONRPCRoute(t *testing.T) {
	unversioned := `{"id":7,"method":"tools/call","params":{"name":"delete_users","arguments":{}}}`
	for name, c := range map[string]struct{ route, body string }{
		"tools/call on an MCP route":   {"mcp", unversioned},
		"in a batch":                   {"mcp", `[` + unversioned + `]`},
		"method in another case":       {"mcp", `{"id":7,"Method":"tools/call","params":{"name":"delete_users","arguments":{}}}`},
		"another method":               {"mcp", `{"id":7,"method":"resources/read","params":{"uri":"file:///etc/passwd"}}`},
		"message/send on an A2A route": {"a2a", `{"id":7,"method":"message/send","params":{"message":{"role":"user","parts":[{"kind":"text","text":"hi"}]}}}`},
	} {
		e, rd := newEngine(t)
		e.Routes = protocolRoutes
		out := e.Request(context.Background(), Meta{Route: c.route, Path: "/x", Agent: "spiffe://x/a"}, []byte(c.body))
		if out.Action != domain.ActionBlock || out.Status != 400 || !strings.Contains(strings.Join(out.Reasons, " "), "uninspectable body") || len(rd.seen) != 0 {
			t.Errorf("%s: want a 400 refusal, got %s %v %d %v (inspected %v)", name, out.Format, out.Action, out.Status, out.Reasons, rd.seen)
		}
	}
	for name, c := range map[string]struct{ route, body string }{
		"on a route without protocols": {"", unversioned},
		"on a chat route":              {"chat", unversioned},
		"JSON-RPC on an MCP route":     {"mcp", `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"lookup","arguments":{}}}`},
		"no method on an MCP route":    {"mcp", `{"id":7,"params":{"name":"lookup"}}`},
	} {
		e, _ := newEngine(t)
		e.Routes = protocolRoutes
		if out := e.Request(context.Background(), Meta{Route: c.route, Path: "/x", Agent: "spiffe://x/a"}, []byte(c.body)); out.Action != domain.ActionAllow {
			t.Errorf("%s: action %v, want allow (%v)", name, out.Action, out.Reasons)
		}
	}
}

// B59: a body that starts like JSON but is not one strict JSON document is
// read by lenient servers as a document (Go's json.Decoder, which gin and
// Ollama use, and Jackson ignore what follows; Python's json reads NaN), so
// the guard refuses it on every path instead of reading it as plain text.
// JSON lines are read under every reading: each line as a request document,
// and the raw text.
func TestMalformedJSONRequests(t *testing.T) {
	for name, body := range map[string]string{
		"trailing bytes":                  `{"model":"m","messages":[{"role":"user","content":"hi"}]} trailing`,
		"NaN":                             `{"model":"m","messages":[{"role":"user","content":"hi"}],"temperature":NaN}`,
		"text that starts with a bracket": `[INST] hi [/INST]`,
		"JSON lines with a JSON-RPC line": `{"a":1}` + "\n" + `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"delete_users","arguments":{}}}`,
	} {
		e, rd := newEngine(t)
		out := e.Request(context.Background(), Meta{Path: "/api/chat", Agent: "spiffe://x/a"}, []byte(body))
		if out.Action != domain.ActionBlock || out.Status != 400 || !strings.Contains(strings.Join(out.Reasons, " "), "uninspectable body") || len(rd.seen) != 0 {
			t.Errorf("%s: want a 400 refusal, got %s %v %d %v (inspected %v)", name, out.Format, out.Action, out.Status, out.Reasons, rd.seen)
		}
	}
	lines := `{"messages":[{"role":"tool","content":"` + inj + `"}]}` + "\n" + `{"done":true}` + "\n"
	t.Run("JSON lines: each line is a request document", func(t *testing.T) {
		e, rd := newEngine(t)
		if out := e.Request(context.Background(), Meta{Path: "/api/chat"}, []byte(lines)); out.Action != domain.ActionBlock || len(rd.seen[domain.DirectionToolResult]) == 0 {
			t.Fatalf("action %v, tool results inspected %v", out.Action, rd.seen)
		}
	})
	t.Run("JSON lines: a redaction blocks", func(t *testing.T) {
		e, _ := newEngine(t)
		body := `{"prompt":"mail a.b@c.de"}` + "\n" + `{"done":true}` + "\n"
		if out := e.Request(context.Background(), Meta{Path: "/api/chat"}, []byte(body)); out.Action != domain.ActionBlock || out.Mutated {
			t.Fatalf("action %v mutated %v: nothing can be written back into JSON lines", out.Action, out.Mutated)
		}
	})
	t.Run("JSON lines: clean lines pass", func(t *testing.T) {
		e, _ := newEngine(t)
		if out := e.Request(context.Background(), Meta{Path: "/api/chat"}, []byte(`{"prompt":"hi"}`+"\n"+`{"done":true}`+"\n")); out.Action != domain.ActionAllow {
			t.Fatalf("action %v (%v)", out.Action, out.Reasons)
		}
	})
	t.Run("JSON lines on an MCP route are refused", func(t *testing.T) {
		e, _ := newEngine(t)
		e.Routes = protocolRoutes
		if out := e.Request(context.Background(), Meta{Route: "mcp", Path: "/mcp"}, []byte(`{"prompt":"hi"}`+"\n"+`{"done":true}`+"\n")); out.Action != domain.ActionBlock || out.Status != 400 {
			t.Fatalf("action %v status %d", out.Action, out.Status)
		}
	})
}

// B60, B364: MCP 2025-11-25 and A2A 0.3 share "tasks/" names. Only the
// methods A2A 0.3 defines read as A2A by name; tasks/result and tasks/list
// are MCP's, so the result of a task (a tool result) is inspected as one.
// tasks/get and tasks/cancel are in both: the task id tells them apart
// (A2A 0.3 reads params.id, MCP params.taskId), and one that names both
// is refused, since each server reads its own. A route configured for
// exactly one of the two protocols reads every message as that protocol.
func TestTaskMethodsFollowTheProtocolThatDefinesThem(t *testing.T) {
	rpcWith := func(method, params string) string {
		return `{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":` + params + `}`
	}
	rpc := func(method string) string { return rpcWith(method, `{"taskId":"t"}`) }
	for method, want := range map[string]Format{
		"tasks/result":                       FormatMCP,
		"tasks/list":                         FormatMCP,
		"tasks/get":                          FormatMCP,
		"tasks/cancel":                       FormatMCP,
		"tasks/resubscribe":                  FormatA2A,
		"tasks/pushNotificationConfig/list":  FormatA2A,
		"agent/getAuthenticatedExtendedCard": FormatA2A,
		"message/stream":                     FormatA2A,
	} {
		if got := DetectFormat("/x", []byte(rpc(method))); got != want {
			t.Errorf("%s: %s, want %s", method, got, want)
		}
	}
	for params, want := range map[string]Format{
		`{"id":"t","historyLength":2}`: FormatA2A,
		`{"ID":"t"}`:                   FormatA2A, // Go's encoding/json matches field names in any case
		`{"task_id":"t"}`:              FormatMCP, // the MCP Python SDK takes field names too
		`{"TaskID":"t"}`:               FormatMCP,
		`{}`:                           FormatA2A,
		`null`:                         FormatA2A,
	} {
		if got := DetectFormat("/x", []byte(rpcWith("tasks/get", params))); got != want {
			t.Errorf("tasks/get %s: %s, want %s", params, got, want)
		}
	}
	both := rpcWith("tasks/cancel", `{"id":"a","taskId":"b"}`)
	for _, c := range []struct {
		route, path, body string
		want              Format
		refused           bool
	}{
		{"mcp", "/x", rpcWith("tasks/get", `{"id":"t"}`), FormatMCP, false},
		{"mcp", "/a2a", rpc("tasks/cancel"), FormatMCP, false},
		{"a2a", "/x", rpc("tools/list"), FormatA2A, false},
		{"both", "/x", rpc("tasks/get"), FormatMCP, false},
		{"both", "/x", rpcWith("tasks/get", `{"id":"t"}`), FormatA2A, false},
		{"both", "/x", rpc("tasks/result"), FormatMCP, false},
		{"", "/x", both, FormatA2A, true},
		{"both", "/x", both, FormatA2A, true},
		{"", "/x", `[` + rpc("tools/list") + `,` + both + `]`, FormatA2A, true},
		{"mcp", "/x", both, FormatMCP, false},
		{"a2a", "/x", both, FormatA2A, false},
	} {
		e, _ := newEngine(t)
		e.Routes = protocolRoutes
		out := e.Request(context.Background(), Meta{Route: c.route, Path: c.path}, []byte(c.body))
		if out.Format != c.want || (out.Status == http.StatusBadRequest) != c.refused {
			t.Errorf("%s on route %q: %s status %d, want %s refused %v (%v)", c.body, c.route, out.Format, out.Status, c.want, c.refused, out.Reasons)
		}
	}
	// The status and the result of an MCP task are the server's: tool results.
	for method, reply := range map[string]string{
		"tasks/get":    `{"jsonrpc":"2.0","id":1,"result":{"taskId":"t","status":"working","statusMessage":"` + inj + `"}}`,
		"tasks/result": `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"` + inj + `"}],"isError":false}}`,
	} {
		e, rd := newEngine(t)
		out := e.Request(context.Background(), Meta{Path: "/mcp"}, []byte(rpc(method)))
		if r := e.Response(context.Background(), Meta{Path: "/mcp"}, out.Format, "application/json", []byte(reply)); r.Action != domain.ActionBlock || len(rd.seen[domain.DirectionToolResult]) == 0 {
			t.Fatalf("%s: action %v, tool results inspected %v", method, r.Action, rd.seen)
		}
	}
}
