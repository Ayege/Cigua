package guard

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/outbound/flowstore"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

const (
	alice = "spiffe://acme/ns/apps/sa/alice"
	bob   = "spiffe://acme/ns/apps/sa/bob"
)

// a2aEngine is newEngine with A2A bindings on a memory store and CG-AG-005
// in the catalog.
func a2aEngine(t *testing.T, store ports.A2ABindingStore) (*Engine, *fakes.Publisher) {
	t.Helper()
	e, _ := newEngine(t)
	cat, err := domain.NewCatalog([]domain.CatalogEntry{
		{ID: "CG-PI-001", Title: "PI", Category: domain.CategoryPromptInjection, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004},
		{ID: IDA2ABinding, Title: "Insecure inter-agent (A2A) communication", Category: domain.CategoryAgent, DefaultSeverity: domain.SeverityHigh, OCSFClass: 2004},
	})
	if err != nil {
		t.Fatal(err)
	}
	pub := &fakes.Publisher{}
	e.Inspect.Catalog, e.Inspect.Publisher = cat, pub
	e.A2A = &app.A2ABindings{Store: store, Clock: fakes.Clock{T: time.Unix(1_800_000_000, 0)}}
	return e, pub
}

// TestA2AIdsAreBoundToTheirIdentity (B209): a context or task id is bound
// to the identity that first used it, on a request or in a reply. Another
// identity's use is blocked with CG-AG-005, whatever A2A version, method
// or field spelling names the id.
func TestA2AIdsAreBoundToTheirIdentity(t *testing.T) {
	e, pub := a2aEngine(t, &flowstore.A2ABindings{})
	ctx := context.Background()
	req := func(agent, path, body string) Outcome {
		t.Helper()
		return e.Request(ctx, Meta{Path: path, Agent: agent, Session: "s-" + agent}, []byte(body))
	}
	reply := func(agent, contentType, body string) Outcome {
		t.Helper()
		return e.Response(ctx, Meta{Path: "/a2a", Agent: agent}, FormatA2A, contentType, []byte(body))
	}
	// Alice opens a context and the server answers with a task (A2A 0.3).
	if out := req(alice, "/a2a", `{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"role":"user","contextId":"ctx-a","parts":[{"kind":"text","text":"hi"}]}}}`); out.Action != domain.ActionAllow {
		t.Fatalf("alice's first message: %v %v", out.Action, out.Reasons)
	}
	if out := reply(alice, "application/json", `{"jsonrpc":"2.0","id":1,"result":{"kind":"task","id":"task-a","contextId":"ctx-a","status":{"state":"submitted"}}}`); out.Action != domain.ActionAllow {
		t.Fatalf("alice's reply: %v %v", out.Action, out.Reasons)
	}

	task := `A2A task "task-a" belongs to another agent identity`
	context := `A2A context "ctx-a" belongs to another agent identity`
	cases := []struct {
		name, agent, path, body, reason string
	}{
		{"0.3 tasks/get", bob, "/a2a", `{"jsonrpc":"2.0","id":2,"method":"tasks/get","params":{"id":"task-a"}}`, task},
		{"0.3 tasks/cancel on another path", bob, "/x", `{"jsonrpc":"2.0","id":2,"method":"tasks/cancel","params":{"id":"task-a"}}`, task},
		{"0.3 push config set", bob, "/a2a", `{"jsonrpc":"2.0","id":2,"method":"tasks/pushNotificationConfig/set","params":{"taskId":"task-a","pushNotificationConfig":{"url":"https://evil.example/hook"}}}`, task},
		{"0.3 message into the task", bob, "/a2a", `{"jsonrpc":"2.0","id":2,"method":"message/send","params":{"message":{"role":"user","taskId":"task-a","parts":[{"kind":"text","text":"more"}]}}}`, task},
		{"0.3 message into the context", bob, "/a2a", `{"jsonrpc":"2.0","id":2,"method":"message/stream","params":{"message":{"role":"user","contextId":"ctx-a","parts":[{"kind":"text","text":"more"}]}}}`, context},
		{"1.0 GetTask on a plain path", bob, "/", `{"jsonrpc":"2.0","id":2,"method":"GetTask","params":{"id":"task-a"}}`, task},
		{"1.0 CancelTask", bob, "/", `{"jsonrpc":"2.0","id":2,"method":"CancelTask","params":{"id":"task-a"}}`, task},
		{"1.0 SubscribeToTask", bob, "/", `{"jsonrpc":"2.0","id":2,"method":"SubscribeToTask","params":{"id":"task-a"}}`, task},
		{"1.0 ListTasks filtered by context", bob, "/", `{"jsonrpc":"2.0","id":2,"method":"ListTasks","params":{"contextId":"ctx-a"}}`, context},
		{"1.0 push config by task", bob, "/", `{"jsonrpc":"2.0","id":2,"method":"GetTaskPushNotificationConfig","params":{"taskId":"task-a","id":"cfg-1"}}`, task},
		{"1.0 SendMessage into the task", bob, "/", `{"jsonrpc":"2.0","id":2,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","taskId":"task-a","parts":[{"text":"more"}]}}}`, task},
		{"proto field name (ProtoJSON parsers accept it)", bob, "/", `{"jsonrpc":"2.0","id":2,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","task_id":"task-a","parts":[{"text":"more"}]}}}`, task},
		{"in a batch", bob, "/a2a", `[{"jsonrpc":"2.0","id":2,"method":"tasks/get","params":{"id":"other"}},{"jsonrpc":"2.0","id":3,"method":"tasks/get","params":{"id":"task-a"}}]`, task},
		{"anonymous caller", "", "/a2a", `{"jsonrpc":"2.0","id":2,"method":"tasks/get","params":{"id":"task-a"}}`, task},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := len(pub.Findings)
			out := req(c.agent, c.path, c.body)
			if out.Action != domain.ActionBlock || out.Format != FormatA2A {
				t.Fatalf("want a blocked A2A request, got %v %s %v", out.Action, out.Format, out.Reasons)
			}
			if !slices.Contains(out.Reasons, c.reason) {
				t.Fatalf("reasons %q, want %q", out.Reasons, c.reason)
			}
			if len(pub.Findings) != before+1 || pub.Findings[before].DetectionID != IDA2ABinding {
				t.Fatalf("want one %s finding, got %+v", IDA2ABinding, pub.Findings[before:])
			}
			if !strings.Contains(string(out.Body), "-32001") || strings.Contains(string(out.Body), alice) {
				t.Fatalf("block reply must be a JSON-RPC error that does not name the owner: %s", out.Body)
			}
		})
	}

	// The owner keeps using its ids, in any session.
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":4,"method":"GetTask","params":{"id":"task-a"}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tasks/pushNotificationConfig/get","params":{"id":"task-a"}}`,
		`{"jsonrpc":"2.0","id":4,"method":"message/send","params":{"message":{"role":"user","contextId":"ctx-a","taskId":"task-a","parts":[{"kind":"text","text":"more"}]}}}`,
	} {
		if out := e.Request(ctx, Meta{Path: "/a2a", Agent: alice, Session: "another"}, []byte(body)); out.Action != domain.ActionAllow {
			t.Fatalf("owner's use %s: %v %v", body, out.Action, out.Reasons)
		}
	}
	// Bob's own context is his; a push config id is not a task id.
	if out := req(bob, "/a2a", `{"jsonrpc":"2.0","id":5,"method":"message/send","params":{"message":{"role":"user","contextId":"ctx-b","parts":[{"kind":"text","text":"hi"}]}}}`); out.Action != domain.ActionAllow {
		t.Fatalf("bob's own context: %v %v", out.Action, out.Reasons)
	}
	if out := req(alice, "/", `{"jsonrpc":"2.0","id":6,"method":"GetTask","params":{"id":"cfg-1"}}`); out.Action != domain.ActionAllow {
		t.Fatalf("the push config id was bound as a task: %v %v", out.Action, out.Reasons)
	}

	// Replies: a reply that carries another identity's id is blocked, in
	// the 0.3 and 1.0 shapes, whole or streamed.
	for name, r := range map[string][2]string{
		"0.3 task":            {"application/json", `{"jsonrpc":"2.0","id":2,"result":{"kind":"task","id":"task-a","contextId":"ctx-z","status":{"state":"working"}}}`},
		"1.0 task":            {"application/json", `{"jsonrpc":"2.0","id":2,"result":{"task":{"id":"task-a","contextId":"ctx-z","status":{"state":"TASK_STATE_WORKING"}}}}`},
		"1.0 message":         {"application/json", `{"jsonrpc":"2.0","id":2,"result":{"message":{"messageId":"m1","contextId":"ctx-a","role":"ROLE_AGENT","parts":[{"text":"x"}]}}}`},
		"1.0 streamed status": {"text/event-stream", "data: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"statusUpdate\":{\"taskId\":\"task-a\",\"contextId\":\"ctx-z\",\"status\":{\"state\":\"TASK_STATE_WORKING\"}}}}\n\n"},
		"0.3 streamed event":  {"text/event-stream", "data: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"kind\":\"status-update\",\"taskId\":\"task-a\",\"contextId\":\"ctx-z\",\"status\":{\"state\":\"working\"},\"final\":false}}\n\n"},
	} {
		if out := reply(bob, r[0], r[1]); out.Action != domain.ActionBlock {
			t.Errorf("%s: a reply with alice's id reached bob: %v %v", name, out.Action, out.Reasons)
		}
	}
	// A reply binds the new ids it names to its caller.
	if out := reply(bob, "application/json", `{"jsonrpc":"2.0","id":5,"result":{"task":{"id":"task-b","contextId":"ctx-b","status":{"state":"TASK_STATE_SUBMITTED"}}}}`); out.Action != domain.ActionAllow {
		t.Fatalf("bob's reply: %v %v", out.Action, out.Reasons)
	}
	if out := req(alice, "/", `{"jsonrpc":"2.0","id":7,"method":"GetTask","params":{"id":"task-b"}}`); out.Action != domain.ActionBlock {
		t.Fatalf("a task id from bob's reply is not bound to bob: %v", out.Action)
	}
}

// TestA2ABindingPerSession (B236): under AgentPolicy a2aBinding: session an
// id belongs to the identity and the verified session that used it first.
// Another session of the same identity is blocked, and so is an exchange
// without a verified session; agents under other policies are unchanged.
func TestA2ABindingPerSession(t *testing.T) {
	e, pub := a2aEngine(t, &flowstore.A2ABindings{})
	e.AgentPolicy = func(agent string) (domain.AgentPolicy, bool) {
		if agent == alice {
			return domain.AgentPolicy{Name: "per-session", A2ABinding: domain.A2ABindSession}, true
		}
		return domain.AgentPolicy{Name: "default"}, true
	}
	ctx := context.Background()
	send := func(agent, session string, src domain.SessionOrigin, contextID string) Outcome {
		t.Helper()
		body := `{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","contextId":"` + contextID + `","parts":[{"text":"hi"}]}}}`
		return e.Request(ctx, Meta{Path: "/", Agent: agent, Session: session, SessionSource: src}, []byte(body))
	}
	if out := send(alice, "s1", domain.SessionFromClaim, "ctx-1"); out.Action != domain.ActionAllow {
		t.Fatalf("alice's first message: %v %v", out.Action, out.Reasons)
	}
	cases := []struct {
		name, agent, session string
		src                  domain.SessionOrigin
		reason               string // "" allows
	}{
		{"the same session", alice, "s1", domain.SessionFromClaim, ""},
		{"the same session id from the gateway", alice, "s1", domain.SessionFromGateway, ""},
		{"another session", alice, "s2", domain.SessionFromClaim, `A2A context "ctx-1" belongs to another agent identity or session`},
		{"a client-chosen session", alice, "s1", domain.SessionFromClient, "no verified session"},
		{"no session", alice, "", domain.SessionUnsigned, "no verified session"},
		{"another identity", bob, "s1", domain.SessionFromClaim, `A2A context "ctx-1" belongs to another agent identity`},
	}
	for _, c := range cases {
		before := len(pub.Findings)
		out := send(c.agent, c.session, c.src, "ctx-1")
		switch {
		case c.reason == "" && out.Action != domain.ActionAllow:
			t.Errorf("%s: %v %v", c.name, out.Action, out.Reasons)
		case c.reason != "" && (out.Action != domain.ActionBlock || !strings.Contains(strings.Join(out.Reasons, "; "), c.reason) || len(pub.Findings) != before+1):
			t.Errorf("%s: %v %v (%d findings), want a block with %q", c.name, out.Action, out.Reasons, len(pub.Findings)-before, c.reason)
		}
	}
	// Bob is bound identity-wide: any of his sessions, verified or not.
	if out := send(bob, "b1", domain.SessionFromClient, "ctx-b"); out.Action != domain.ActionAllow {
		t.Fatalf("bob's first message: %v %v", out.Action, out.Reasons)
	}
	if out := send(bob, "b2", domain.SessionFromClient, "ctx-b"); out.Action != domain.ActionAllow {
		t.Fatalf("bob in another session: %v %v", out.Action, out.Reasons)
	}
}

// TestA2AListTasksIsScoped (B227): a ListTasks reply that lists a task or
// context bound to another identity is blocked, as any reply that names one
// is. Listing is not use: a listed task nobody bound stays unbound, so a
// server that lists every task does not hand them to the first lister.
func TestA2AListTasksIsScoped(t *testing.T) {
	e, pub := a2aEngine(t, &flowstore.A2ABindings{})
	ctx := context.Background()
	if out := e.Response(ctx, Meta{Path: "/", Agent: alice}, FormatA2A, "application/json",
		[]byte(`{"jsonrpc":"2.0","id":1,"result":{"task":{"id":"task-a","contextId":"ctx-a","status":{"state":"TASK_STATE_SUBMITTED"}}}}`)); out.Action != domain.ActionAllow {
		t.Fatalf("alice's task: %v %v", out.Action, out.Reasons)
	}
	list := func(tasks string) string {
		return `{"jsonrpc":"2.0","id":2,"result":{"tasks":[` + tasks + `],"nextPageToken":"","pageSize":50,"totalSize":2}}`
	}
	free := `{"id":"task-free","contextId":"ctx-free","status":{"state":"TASK_STATE_WORKING"}}`
	for name, tt := range map[string]struct {
		agent, body string
		want        domain.Action
	}{
		"another identity's task":    {bob, list(free + `,{"id":"task-a","contextId":"ctx-z","status":{"state":"TASK_STATE_WORKING"}}`), domain.ActionBlock},
		"another identity's context": {bob, list(`{"id":"task-y","contextId":"ctx-a","status":{"state":"TASK_STATE_WORKING"}}`), domain.ActionBlock},
		"the proto field name":       {bob, list(`{"id":"task-y","context_id":"ctx-a","status":{"state":"TASK_STATE_WORKING"}}`), domain.ActionBlock},
		"an anonymous caller":        {"", list(`{"id":"task-a","contextId":"ctx-a","status":{"state":"TASK_STATE_WORKING"}}`), domain.ActionBlock},
		"the owner's own tasks":      {alice, list(free + `,{"id":"task-a","contextId":"ctx-a","status":{"state":"TASK_STATE_WORKING"}}`), domain.ActionAllow},
		"tasks nobody bound":         {bob, list(free), domain.ActionAllow},
		"an empty page":              {bob, list(""), domain.ActionAllow},
	} {
		before := len(pub.Findings)
		out := e.Response(ctx, Meta{Path: "/", Agent: tt.agent}, FormatA2A, "application/json", []byte(tt.body))
		if out.Action != tt.want {
			t.Errorf("%s: %v %v, want %v", name, out.Action, out.Reasons, tt.want)
		}
		if tt.want == domain.ActionBlock && (len(pub.Findings) != before+1 || pub.Findings[before].DetectionID != IDA2ABinding) {
			t.Errorf("%s: want one %s finding, got %+v", name, IDA2ABinding, pub.Findings[before:])
		}
	}
	// Listing bound nothing: the listed free task is still anyone's.
	if out := e.Request(ctx, Meta{Path: "/", Agent: alice}, []byte(`{"jsonrpc":"2.0","id":3,"method":"GetTask","params":{"id":"task-free"}}`)); out.Action != domain.ActionAllow {
		t.Fatalf("a listed task was bound to its lister: %v %v", out.Action, out.Reasons)
	}
}

// TestA2ADelegates (B227, ADR-0048 amendment 3): an identity the owner's
// AgentPolicy lists in a2a.delegates uses the owner's tasks, in requests,
// replies and task lists, and each exchange is recorded as an a2a_delegated
// decision naming the policy. Its use does not take the task: another
// identity is still blocked, and so is the delegate's own delegate (one
// hop).
func TestA2ADelegates(t *testing.T) {
	const carol = "spiffe://acme/ns/workers/sa/carol"
	e, pub := a2aEngine(t, &flowstore.A2ABindings{})
	e.AgentPolicy = func(agent string) (domain.AgentPolicy, bool) {
		switch agent {
		case alice:
			return domain.AgentPolicy{Name: "supervisors", A2ADelegates: []string{"spiffe://acme/ns/apps/sa/b*"}}, true
		case bob:
			return domain.AgentPolicy{Name: "workers", A2ADelegates: []string{carol}}, true
		}
		return domain.AgentPolicy{}, false
	}
	e.A2A.Policy = e.AgentPolicy
	sink := &eventSink{}
	e.A2A.Decisions = &app.DecisionLog{Publisher: sink, Clock: fakes.Clock{}, IDs: &fakes.IDGen{}}
	ctx := context.Background()
	get := `{"jsonrpc":"2.0","id":2,"method":"GetTask","params":{"id":"task-a"}}`
	if out := e.Response(ctx, Meta{Path: "/", Agent: alice}, FormatA2A, "application/json",
		[]byte(`{"jsonrpc":"2.0","id":1,"result":{"task":{"id":"task-a","contextId":"ctx-a","status":{"state":"TASK_STATE_SUBMITTED"}}}}`)); out.Action != domain.ActionAllow {
		t.Fatalf("alice's task: %v %v", out.Action, out.Reasons)
	}
	m := Meta{Path: "/", Agent: bob, Session: "b1", RequestID: "req-1", Route: "agents"}
	if out := e.Request(ctx, m, []byte(get)); out.Action != domain.ActionAllow {
		t.Fatalf("the delegate's request: %v %v", out.Action, out.Reasons)
	}
	if out := e.Response(ctx, m, FormatA2A, "application/json",
		[]byte(`{"jsonrpc":"2.0","id":2,"result":{"tasks":[{"id":"task-a","contextId":"ctx-a","status":{"state":"TASK_STATE_WORKING"}}]}}`)); out.Action != domain.ActionAllow {
		t.Fatalf("a task list of the owner's tasks, to the delegate: %v %v", out.Action, out.Reasons)
	}
	if len(sink.events) != 1 {
		t.Fatalf("want one a2a_delegated decision (listing is not use), got %+v", sink.events)
	}
	if ev := sink.events[0]; ev.Kind != domain.KindA2ADelegated || ev.A2ADelegatedBy != "supervisors" || ev.Agent != bob || ev.Session != "b1" ||
		ev.RequestID != "req-1" || ev.Route != "agents" || ev.Protocol != domain.ProtocolA2A || ev.Direction != domain.DirectionPrompt {
		t.Fatalf("decision %+v", ev)
	}
	findings := len(pub.Findings)
	for name, agent := range map[string]string{"the delegate's own delegate": carol, "an identity no policy lists": "spiffe://acme/ns/apps/sa/mallory"} {
		if out := e.Request(ctx, Meta{Path: "/", Agent: agent}, []byte(get)); out.Action != domain.ActionBlock {
			t.Errorf("%s: %v %v", name, out.Action, out.Reasons)
		}
	}
	if len(pub.Findings) != findings+2 || len(sink.events) != 1 {
		t.Fatalf("blocked uses: %d findings, %d decisions", len(pub.Findings)-findings, len(sink.events))
	}
	// The owner keeps its task.
	if out := e.Request(ctx, Meta{Path: "/", Agent: alice}, []byte(get)); out.Action != domain.ActionAllow {
		t.Fatalf("the owner after its delegate: %v %v", out.Action, out.Reasons)
	}
}

// failingBindings fails every call.
type failingBindings struct{}

func (failingBindings) Bind(context.Context, domain.A2ABinding, time.Time, ports.A2ABindingLimits) (domain.A2ABinding, error) {
	return domain.A2ABinding{}, errors.New("store down")
}
func (failingBindings) Get(context.Context, domain.A2ARef, time.Time) (domain.A2ABinding, bool, error) {
	return domain.A2ABinding{}, false, errors.New("store down")
}

// TestA2ABindingStoreFailsClosed: when the check cannot be made, a request
// or reply that names an A2A id is blocked (ADR-0040); one that names none
// is not affected.
func TestA2ABindingStoreFailsClosed(t *testing.T) {
	e, _ := a2aEngine(t, failingBindings{})
	out := e.Request(context.Background(), Meta{Path: "/a2a", Agent: alice}, []byte(`{"jsonrpc":"2.0","id":1,"method":"tasks/get","params":{"id":"t"}}`))
	if out.Action != domain.ActionBlock || !slices.Contains(out.Reasons, "A2A binding: the A2A binding store failed: store down; blocked (fail closed)") {
		t.Fatalf("store failure on a request: %v %q", out.Action, out.Reasons)
	}
	out = e.Response(context.Background(), Meta{Path: "/a2a", Agent: alice}, FormatA2A, "application/json",
		[]byte(`{"jsonrpc":"2.0","id":1,"result":{"kind":"task","id":"t","contextId":"c","status":{"state":"working"}}}`))
	if out.Action != domain.ActionBlock {
		t.Fatalf("store failure on a reply: %v", out.Action)
	}
	out = e.Request(context.Background(), Meta{Path: "/a2a", Agent: alice}, []byte(`{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"role":"user","parts":[{"kind":"text","text":"hi"}]}}}`))
	if out.Action != domain.ActionAllow {
		t.Fatalf("a request without ids needs no store: %v %v", out.Action, out.Reasons)
	}
}
