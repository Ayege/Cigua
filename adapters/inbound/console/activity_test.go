package console

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

func says(p []Phrase) string { return Event{Says: p}.Text() }

func TestEventSentences(t *testing.T) {
	for _, c := range []struct {
		kind, action, agent, actor string
		self                       bool
		want                       string
	}{
		{evToolCall, "allow", "spiffe://x/ns/s/bot", "", false, "bot called refund on billing"},
		{evToolCall, "allow", "", "", true, "Called refund on billing"},
		{evAskApp, "require_approval", "spiffe://x/bot", "", false, "bot asked to call refund on billing"},
		{evDecided, "allow", "spiffe://x/bot", "amy", false, "amy approved a call to refund by bot"},
		{evDecided, "block", "spiffe://x/bot", "amy", false, "amy denied a call to refund by bot"},
		{evQuar, "block", "spiffe://x/bot", "amy", false, "amy quarantined bot"},
		{evQuar, "block", "", "amy", true, "amy quarantined this agent"},
		{evMute, "allow", "", "", false, "Someone muted alerts"},
		{evAlert, "allow", "", "", false, "An alert rule fired"},
		{"", "flag", "", "", false, "Decision"},
	} {
		e := sayEvent(c.kind, c.action, c.agent, c.actor, "refund", "billing", "", "", c.self)
		if got := e.Text(); got != c.want {
			t.Errorf("%s: %q, want %q", c.kind, got, c.want)
		}
	}
	if e := sayEvent(evToolCall, "allow", "spiffe://x/ns/s/bot", "", "refund", "", "", "", false); e.Says[0].Title != "spiffe://x/ns/s/bot" {
		t.Error("the agent's readable name carries its SPIFFE id as a title")
	}
}

// Kinds the guard added after the page was designed must be named in plain
// words and attributed to the system or the agent they concern, not shown
// as a bare "Quarantine ended" by the agent itself.
func TestEventSentencesNameEveryDecisionKind(t *testing.T) {
	for _, c := range []struct {
		kind, want, icon, actor string
	}{
		{string(domain.KindQuarantineEnded), "One quarantine of bot ended; another still holds it", "ev-lock", "system|"},
		{string(domain.KindPlaybookRun), "A response playbook acted on bot", "ev-alert", "system|"},
		{string(domain.KindPlaybookDryRun), "A response playbook would have acted on bot (dry run: nothing changed)", "ev-alert", "system|"},
		{string(domain.KindPlaybookLimited), "A response playbook was triggered past its rate limit and did nothing", "ev-alert", "system|"},
		{string(domain.KindScanFailed), "A requested scan did not complete: the artifact is not known to be clean", "ev-inspect", "system|"},
		{string(domain.KindA2ADelegated), "bot called another agent under a delegation", "ev-approval", "agent|spiffe://x/bot"},
	} {
		e := sayEvent(c.kind, "allow", "spiffe://x/bot", "", "", "", "", "", false)
		if got := e.Text(); got != c.want || e.Icon != c.icon || e.Actor != c.actor {
			t.Errorf("%s: %q icon %q actor %q, want %q %q %q", c.kind, got, e.Icon, e.Actor, c.want, c.icon, c.actor)
		}
	}
	// The quarantine that ended is not a release: the agent stays blocked.
	if got := sayEvent(string(domain.KindQuarantineEnded), "", "spiffe://x/bot", "", "", "", "", "", true).Text(); got != "One quarantine of this agent ended; another still holds it" {
		t.Errorf("on the agent's own page: %q", got)
	}
}

func TestGroupEventsFoldsRunsOfOneActor(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	at := func(e Event, min int) Event { e.Time = now.Add(-time.Duration(min) * time.Minute); return e }
	var evs []Event
	for i := range 4 {
		action := "allow"
		if i == 2 {
			action = "block"
		}
		evs = append(evs, at(sayEvent(evToolCall, action, "spiffe://x/bot", "", "refund", "billing", "", "", false), i))
	}
	evs = append(evs, at(sayEvent(evMute, "allow", "", "amy", "", "", "", "", false), 5),
		at(sayEvent(evToolCall, "allow", "spiffe://x/bot", "", "send", "mail", "", "", false), 6),
		at(sayEvent(evInspect, "allow", "spiffe://x/bot", "", "", "", "", "", false), 7),
		at(sayEvent(evAskApp, "require_approval", "spiffe://x/bot", "", "send", "mail", "", "", false), 8),
		at(sayEvent(evToolCall, "allow", "spiffe://x/bot", "", "send", "mail", "", "", false), 60*24))
	days := groupEvents(evs, now)
	if len(days) != 2 || days[0].Label != "Today" || days[1].Label != "Yesterday" {
		t.Fatalf("days %+v", days)
	}
	g := days[0].Groups
	if len(g) != 3 {
		t.Fatalf("groups %d", len(g))
	}
	if g[0].N != 4 || says(g[0].Says) != "bot made 4 tool calls to refund" || g[0].Verdicts != "3 allowed, 1 blocked" || g[0].Worst != "block" {
		t.Errorf("a run of tool calls: %d %q %q %q", g[0].N, says(g[0].Says), g[0].Verdicts, g[0].Worst)
	}
	if g[1].N != 1 || g[1].Lead.Text() != "amy muted alerts" {
		t.Errorf("a person's change stands alone: %+v", g[1])
	}
	if got := says(g[2].Says); got != "3 events from bot: 1 tool call, 1 inspection and 1 approval request" {
		t.Errorf("related events of mixed kinds: %q", got)
	}
	if len(days[1].Groups) != 1 || days[1].Groups[0].N != 1 {
		t.Error("a run does not cross midnight")
	}
}

// volumeData answers the chart's facet calls and counts them.
type volumeData struct {
	*fakeData
	mu      sync.Mutex
	queries []string
}

func (v *volumeData) Facets(_ context.Context, s Search, fields []string) (map[string][]domain.FacetCount, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(fields) == 1 && fields[0] == fieldAction {
		v.queries = append(v.queries, s.Query)
		return map[string][]domain.FacetCount{fieldAction: {{Value: "allow", Count: 3}, {Value: "block", Count: 1}}}, nil
	}
	return map[string][]domain.FacetCount{fieldAction: {{Value: "allow", Count: 30}, {Value: "block", Count: 4}}}, nil
}

func TestVolumeChartCountsEachStep(t *testing.T) {
	d := &volumeData{fakeData: newFake()}
	s, _ := newServer(t, d, Auth{LocalToken: "tok"})
	now := time.Date(2026, 12, 9, 12, 30, 0, 0, time.UTC)
	c, nums, step := s.volume(context.Background(), SearchView{Query: "tool:refund since:24h"}, now)
	if len(c.Cols) != 24 || len(nums) != 24 || step != "hour" || len(d.queries) != 24 {
		t.Fatalf("24h: %d columns, %d rows, step %q, %d calls", len(c.Cols), len(nums), step, len(d.queries))
	}
	if c.Cols[0].Total != 4 || c.Cols[0].Blocked != 1 {
		t.Errorf("a column counts every verdict and the blocked ones: %+v", c.Cols[0])
	}
	first := false
	for _, q := range d.queries {
		if !strings.HasPrefix(q, "tool:refund since:") {
			t.Errorf("a step keeps the filters and replaces the range: %q", q)
		}
		if strings.Contains(q, "since:2026-12-08T13:00:00Z until:2026-12-08T14:00:00Z") {
			first = true
		}
	}
	if !first {
		t.Errorf("steps start on the hour: %v", d.queries)
	}
	if _, _, step := s.volume(context.Background(), SearchView{Query: "since:30d"}, now); step != "day" {
		t.Errorf("30d steps by %q", step)
	}
	for _, sv := range []SearchView{{Query: "since:2026-12-01 until:2026-12-03"}, {Query: "since:24h", View: "kill-switch"}, {Query: "tool:refund"},
		{Query: "since:10m"}, {Query: "since:11m"}} {
		if c, _, _ := s.volume(context.Background(), sv, now); len(c.Cols) != 0 {
			t.Errorf("%+v draws no chart", sv)
		}
	}
}

func TestActivityPageShowsVolumeAndBlocked(t *testing.T) {
	d := &volumeData{fakeData: newFake()}
	_, h := newServer(t, d, Auth{LocalToken: "tok"})
	b := do(h, "GET", "/activity", nil, cookie).Body.String()
	for _, want := range []string{"Events per hour", `href="/activity?q=since%3A24h&#43;action%3Ablock">4 blocked</a>`, "2 of 34 events", "Show the numbers"} {
		if !strings.Contains(b, want) {
			t.Errorf("activity misses %q", want)
		}
	}
}

// TestSentencesIsolateNames: a name from a request may carry a direction
// override (U+202E); each phrase is its own bdi, so the override cannot
// reorder the verb or the other names of the sentence.
func TestSentencesIsolateNames(t *testing.T) {
	s, _ := newServer(t, newFake(), Auth{LocalToken: "tok"})
	e := sayEvent(evToolCall, actBlock, "spiffe://x/ns/a/bot\u202e", "", "refund\u202e", "billing\u202e", "", "", false)
	var b strings.Builder
	if err := s.pages[pageActivity].ExecuteTemplate(&b, "says", e.Says); err != nil {
		t.Fatal(err)
	}
	want := `<b title="spiffe://x/ns/a/bot\u202e"><bdi>bot\u202e</bdi></b><bdi> called </bdi><b><bdi>refund\u202e</bdi></b><bdi> on billing\u202e</bdi>`
	if want = strings.ReplaceAll(want, `\u202e`, "\u202e"); b.String() != want {
		t.Fatalf("got  %s\nwant %s", b.String(), want)
	}
}
