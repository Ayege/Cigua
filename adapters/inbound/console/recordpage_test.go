package console

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/present/activity"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/domain"
)

// flowHold is a tool call held by flow control: an argument came from
// untrusted content.
func flowHold() domain.DecisionEvent {
	hit := "argument to of mail/send comes from untrusted content (class egress)"
	return domain.DecisionEvent{ID: "d-1", Time: time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC), Kind: domain.KindToolCall,
		Agent: "spiffe://x/a", Server: "mail", Tool: "send", ToolClass: domain.ClassEgress, FlowMode: domain.FlowApprove,
		Action: domain.ActionRequireApproval, Control: domain.ControlFlow, Untrusted: true, TaintedArgs: []string{"to"},
		FlowHits: []string{hit}, Reasons: []string{"flow control: " + hit}}
}

// recordData serves one decision: a few columns from Search, every flow
// fact from Export, and the timeline from Activity.
type recordData struct {
	*fakeData
	event domain.DecisionEvent
	items []ActivityItem
}

func (d *recordData) Search(_ context.Context, s Search) (Table, error) {
	if s.Collection != collDecisions {
		return d.fakeData.Search(context.Background(), s)
	}
	return Table{Header: []string{"kind", "action", "control", "agent", "tool", "server", "uid"},
		Rows: [][]string{{"tool_call", "require_approval", "flow", "spiffe://x/a", "send", "mail", "d-1"}}}, nil
}

func (d *recordData) Export(_ context.Context, s Search) ([]byte, string, error) {
	if s.Collection != collDecisions {
		return d.fakeData.Export(context.Background(), s)
	}
	b, err := json.Marshal(activity.Decision(d.event))
	return b, "application/json", err
}

func (d *recordData) Activity(context.Context, string, string, string) ([]ActivityItem, error) {
	return d.items, nil
}

func TestRecordPageExplainsTheDecision(t *testing.T) {
	_, h := newServer(t, &recordData{fakeData: newFake(), event: flowHold()}, Auth{LocalToken: "tok"})
	b := do(h, "GET", "/decisions/d-1", nil, cookie).Body.String()
	for _, want := range []string{"<h2>Why ", "<strong>Held for approval by information-flow control (flow mode approve).</strong>",
		"<li>Argument &#34;to&#34; of mail/send comes from untrusted content (class egress).</li>"} {
		if !strings.Contains(b, want) {
			t.Errorf("decision page lacks %q", want)
		}
	}
	// The reason that repeats the hit is not said twice.
	if strings.Contains(b, "<li>Flow control: argument") {
		t.Error("the flow-control reason repeats its hit")
	}
}

// The parent a call named and the root session of a signed claim are
// facts of the decision: the record page and the activity drawer say them in
// the redesigned layout too, with a client-supplied id quoted and bounded.
func TestRecordAndDrawerShowTheParentAndRootSession(t *testing.T) {
	ev := flowHold()
	ev.ParentAgent, ev.ParentSession, ev.RootSession = "spiffe://x/parent", "sess-parent", "sess-root\u202e"
	_, h := newServer(t, &recordData{fakeData: newFake(), event: ev}, Auth{LocalToken: "tok"})
	for _, path := range []string{"/decisions/d-1", "/activity?open=d-1"} {
		b := do(h, "GET", path, nil, cookie).Body.String()
		for _, want := range []string{
			"<li>Parent: session &#34;sess-parent&#34; of agent &#34;spiffe://x/parent&#34;.</li>",
			"<li>Root session of the chain: &#34;sess-root\\u202e&#34;.</li>",
		} {
			if !strings.Contains(b, want) {
				t.Errorf("%s lacks %q", path, want)
			}
		}
		if strings.Contains(b, "\u202e") && !strings.Contains(b, "\\u202e") {
			t.Errorf("%s: a bidirectional override reached the page unescaped", path)
		}
	}
}

func TestRecordPageExplainsTheFinding(t *testing.T) {
	_, h := newServer(t, newFake(), Auth{LocalToken: "tok"})
	b := do(h, "GET", "/findings/f-1", nil, cookie).Body.String()
	if !strings.Contains(b, "<strong>Blocked: detection CG-PI-001 fired.</strong>") {
		t.Fatal("finding page lacks its outcome sentence")
	}
}

func TestTimelineLeadsWithTheFirstReason(t *testing.T) {
	held := activity.Decision(flowHold())
	read := activity.Decision(domain.DecisionEvent{Kind: domain.KindToolCall, Action: domain.ActionAllow, Server: "docs", Tool: "search",
		ToolClass: domain.ClassRead, Untrusted: true})
	d := &recordData{fakeData: newFake(), items: []ActivityItem{
		{Type: "decision", Time: time.Now(), Kind: "tool_call", Action: "require_approval", Control: "flow", Server: "mail", Tool: "send",
			Flags: []string{"tainted:to"}, Explanation: activity.Explain(held)},
		{Type: "decision", Time: time.Now(), Kind: "tool_call", Action: "allow", Server: "docs", Tool: "search", Explanation: activity.Explain(read)},
	}}
	_, h := newServer(t, d, Auth{LocalToken: "tok"})
	b := do(h, "GET", "/activity?agent=spiffe:%2F%2Fx%2Fa", nil, cookie).Body.String()
	lead := `<span class="ev-lead">Argument &#34;to&#34; of mail/send comes from untrusted content (class egress).</span>`
	if !strings.Contains(b, lead) {
		t.Fatalf("a held call shows its first reason beside the chips")
	}
	if strings.Count(b, `<ul class="why-list">`) != 2 {
		t.Fatal("every explained decision has the full reasons")
	}
	// An allowed call without chips adds no line to the timeline.
	if strings.Contains(b, `<span class="ev-lead">This session had read untrusted content`) {
		t.Fatal("an allowed call must not lead with a sentence")
	}
}

func TestApprovalReasonsAsAList(t *testing.T) {
	d := newFake()
	d.approvals[0].Reason = "flow control: argument to of mail/send comes from untrusted content (class egress); tool mail/send requires approval"
	_, h := newServer(t, d, Auth{LocalToken: "tok"})
	b := do(h, "GET", "/approvals", nil, cookie).Body.String()
	if !strings.Contains(b, "<li>flow control: argument to of mail/send comes from untrusted content (class egress)</li>") ||
		!strings.Contains(b, "<li>tool mail/send requires approval</li>") {
		t.Fatal("several reasons are listed one per line")
	}
	d.approvals[0].Reason = "tool billing/refund requires approval"
	b = do(h, "GET", "/approvals", nil, cookie).Body.String()
	if !strings.Contains(b, `<ul class="why-list"><li>tool billing/refund requires approval</li></ul>`) {
		t.Fatal("a single reason is one line of the list")
	}
	// The reason is the first thing an approver needs, so it is on the card
	// under its heading and not behind a click.
	if !strings.Contains(b, `Why was this held?</h4><div class="held">`) || strings.Contains(b, `<details class="why"`) {
		t.Fatal("the reasons must show without opening anything")
	}
	if !strings.Contains(b, "No detail recorded.") {
		t.Fatal("an approval that kept no detail says so")
	}
}

// The card and the confirm page say where a held call's values came from, as
// text whatever the names hold, and mask what a detector marked.
func TestApprovalShowsWhereValuesCameFrom(t *testing.T) {
	d := newFake()
	a := &d.approvals[0]
	a.Arguments = map[string]any{"to": "mallory@evil.example", "card": "4111111111111111"}
	long := strings.Repeat("field", 100)
	a.Held = &domain.HoldDetail{
		Event: domain.DecisionEvent{Kind: domain.KindToolCall, Action: domain.ActionRequireApproval, Control: domain.ControlFlow,
			ToolClass: domain.ClassPrivileged, FlowMode: domain.FlowApprove, ArgsDigest: "sha256:kept"},
		Arguments: []domain.ArgSource{{Name: "to", Sources: []domain.ContentSource{{Kind: domain.SourceToolResult,
			Tool: "<img src=x onerror=alert(1)>", CallID: "call_1", Order: 1}}}, {Name: long}},
		Sensitive: []string{"card"},
	}
	d.snap.AgentPolicies[0].Spec.ToolClasses = []v1alpha1.ToolClass{{Server: "billing", Tool: "refund", Class: "privileged"}}
	s, h, hdr := local(t, d)
	for _, b := range []string{
		do(h, "GET", "/approvals", nil, hdr).Body.String(),
		do(h, "POST", "/approvals/"+a.ID+"/approve", url.Values{"csrf": {s.csrf(user{Name: "local"})}}, hdr).Body.String(),
	} {
		for _, want := range []string{"A result of tool &#34;&lt;img src=x onerror=alert(1)&gt;&#34;; call id &#34;call_1&#34;, source 1 of this session.",
			"Affected arguments", "No untrusted content with a recorded source carries this value.", "Information-flow control, flow mode approve, taint matching.",
			"Privileged tool", "sha256:kept", "[masked: a detector marked this value as sensitive]", "(cut)"} {
			if !strings.Contains(b, want) {
				t.Errorf("missing %q", want)
			}
		}
		for _, bad := range []string{"<img src=x", "4111111111111111", long} {
			if strings.Contains(b, bad) {
				t.Errorf("shows %q", bad)
			}
		}
	}
}
