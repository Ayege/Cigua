package console

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// uidData answers findings searches with ids and record lookups.
type uidData struct{ *fakeData }

func (d uidData) Search(ctx context.Context, s Search) (Table, error) {
	d.searches = append(d.searches, s)
	if strings.HasPrefix(s.Query, "uid:") {
		return Table{Header: []string{"time", "severity", "detection", "category", "action", "agent", "uid"},
			Rows: [][]string{{"2026-12-02 10:00:00Z", "high", "CG-PI-001", "prompt_injection", "block", "spiffe://x/ns/a/bot-1", "f-1"}}}, nil
	}
	return Table{Header: []string{"time", "severity", "detection", "action", "agent", "route", "tool", "source", "uid"},
		Rows: [][]string{
			{"2026-12-02 10:00:00Z", "high", "CG-PI-001", "block", "spiffe://x/ns/a/bot-1", "chat", "", "guard", "f-1"},
			{"2026-12-02 09:00:00Z", "critical", "CG-DLP-002", "redact", "spiffe://x/ns/a/bot-2", "", "refund", "guard", "f-2"},
			{"2026-12-02 08:00:00Z", "high", "CG-PI-001", "flag", "", "", "", "redteam", "f-3"},
		}}, nil
}

func findingsPage(t *testing.T, target string) string {
	t.Helper()
	_, h := newServer(t, uidData{newFake()}, Auth{LocalToken: "tok"})
	w := do(h, "GET", target, nil, cookie)
	if w.Code != 200 {
		t.Fatalf("%s: %d", target, w.Code)
	}
	return w.Body.String()
}

func TestFindingsTermsAreChipsThatRemoveThemselves(t *testing.T) {
	b := findingsPage(t, "/findings?q="+url.QueryEscape("severity>=high -agent:spiffe://x/ns/a/bot-2 since:7d"))
	for _, want := range []string{
		`Severity at least <b>High</b>`, `Agent is not <b>bot-2</b>`,
		// removing the severity chip keeps the other terms and the range
		`href="/findings?q=-agent%3Aspiffe%3A%2F%2Fx%2Fns%2Fa%2Fbot-2&#43;since%3A7d"`,
		// Clear all keeps only the time range
		`<a class="clear" href="/findings?q=since%3A7d">Clear all</a>`,
		`aria-current="true">7d</a>`,
	} {
		if !strings.Contains(b, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(b, "Since is") {
		t.Error("the time range is the range control, not a chip")
	}
}

func TestFindingsTableIsOneLinePerFinding(t *testing.T) {
	b := findingsPage(t, "/findings?q=since%3A24h&group=none")
	for _, want := range []string{
		// the title comes from the catalog, the id stays visible
		`title="Direct prompt injection">Direct prompt injection</a><code class="id">CG-PI-001</code>`,
		// the asset is the tool, then the route, then the agent's name
		`title="tool refund"><span class="leaf">refund</span></span>`, `title="route chat"><span class="leaf">chat</span></span>`,
		`<span class="act block">Blocked</span>`, `<span class="sev critical">Critical</span>`,
		`aria-current="page">Last 24 hours</a>`,
		`href="/findings?group=none&amp;open=f-1&amp;q=since%3A24h#at-f-1"`,
	} {
		if !strings.Contains(b, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(b, `<th scope="col" class="w-id">Source</th>`) {
		t.Error("Source is off by default")
	}
}

func TestFindingsSidePanel(t *testing.T) {
	b := findingsPage(t, "/findings?q=since%3A24h&open=f-1")
	for _, want := range []string{
		`<aside class="drawer"`, `<h2 id="dr-h">Direct prompt injection</h2>`, `class="is-open" aria-current="true"`,
		`<dt>Category</dt><dd>Prompt injection`, `title="spiffe://x/ns/a/bot-1">bot-1</a>`,
		`href="/findings/f-1">Open full record</a>`,
		`cigua suppressions add --reason "why this is expected" --ttl 7d &#39;detection:CG-PI-001 agent:spiffe://x/ns/a/bot-1&#39;`,
		`<a class="close" href="/findings?q=since%3A24h#at-f-1">`,
	} {
		if !strings.Contains(b, want) {
			t.Errorf("missing %s", want)
		}
	}
	if b := findingsPage(t, "/findings?open=..%2Fx"); !strings.Contains(b, "That is not a record id.") || strings.Contains(b, `<aside class="drawer"`) {
		t.Error("a bad id says so and opens no panel")
	}
}

func TestFindingsDisplayChoicesTravelInTheURL(t *testing.T) {
	b := findingsPage(t, "/findings?q=since%3A24h&display=1&col=source&density=compact&group=severity")
	for _, want := range []string{
		`<th scope="col" class="w-id">Source</th>`, `<table class="table compact">`,
		`<tr class="group-row"><th scope="rowgroup" colspan="3">Critical <span class="muted">1</span>`,
		// the chosen columns ride on every link of the page
		`href="/findings?cols=source&amp;density=compact&amp;group=severity&amp;q=since%3A1h"`,
	} {
		if !strings.Contains(b, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(b, `class="w-asset">Asset</th>`) {
		t.Error("unchecked columns are hidden")
	}
	if i, j := strings.Index(b, ">Critical <span"), strings.Index(b, ">High <span"); i < 0 || j < 0 || i > j {
		t.Error("severity groups go most severe first")
	}
}

func TestFindingsCustomRange(t *testing.T) {
	d := uidData{newFake()}
	_, h := newServer(t, d, Auth{LocalToken: "tok"})
	b := do(h, "GET", "/findings?q="+url.QueryEscape("severity:high since:24h")+"&from=2026-12-01&to=2026-12-03", nil, cookie).Body.String()
	var got string
	for _, s := range d.searches {
		if s.Columns != nil {
			got = s.Query
		}
	}
	if got != "severity:high since:2026-12-01 until:2026-12-04" {
		t.Fatalf("the store gets the dates, the end day included: %q", got)
	}
	if !strings.Contains(b, `2026-12-01 to 2026-12-03`) || strings.Contains(b, `aria-current="true">24h</a>`) {
		t.Error("the custom range is the current one")
	}
	if withRange("since:24h", "nope", "") != "" {
		t.Error("a date that does not parse is dropped")
	}
}

func TestFindingsFilterMenuIncludesAndExcludes(t *testing.T) {
	b := findingsPage(t, "/findings?q=since%3A24h")
	for _, want := range []string{
		`<summary>Severity<span class="on">1</span></summary>`,
		`href="/findings?q=since%3A24h&#43;severity%3Ahigh"`, `href="/findings?q=since%3A24h&#43;-severity%3Ahigh"`,
		// agent values read as names, with the full id on hover
		`title="spiffe://x/a b"><span class="trunc">a b</span>`,
	} {
		if !strings.Contains(b, want) {
			t.Errorf("missing %s", want)
		}
	}
}

// Without ?group= the list is grouped by detection: the title and the id are
// said once in the heading, each row says where the finding is, and the most
// severe detection comes first whatever the store's order.
func TestFindingsAreGroupedByDetectionMostSevereFirst(t *testing.T) {
	b := findingsPage(t, "/findings?q=since%3A24h")
	for _, want := range []string{
		"Most severe first, grouped by detection",
		`<span class="grp-t">Direct prompt injection</span><code class="id">CG-PI-001</code>`,
		`<th scope="col">Where</th>`,
		`href="/findings?open=f-1&amp;q=since%3A24h#at-f-1"`,
	} {
		if !strings.Contains(b, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(b, `class="w-asset">Asset</th>`) {
		t.Error("the row already says where: no second Asset column")
	}
	last := 5
	for _, m := range regexp.MustCompile(`<span class="grp-h"><span class="sev (\w+)">`).FindAllStringSubmatch(b, -1) {
		if r := sevRank[m[1]]; r > last {
			t.Fatalf("group %s comes after a less severe one", m[1])
		} else {
			last = r
		}
	}
	if last == 5 {
		t.Fatal("no group heading carries a severity")
	}
}

func TestPathPartsKeepTheEndWhole(t *testing.T) {
	for in, want := range map[string][2]string{
		"":                                  {"", ""},
		"refund":                            {"", "refund"},
		"billing/refund":                    {"billing/", "refund"},
		"a/b/c":                             {"a/b/", "c"},
		"examples/repo/skills/pdf/SKILL.md": {"examples/repo/skills/", "pdf/SKILL.md"},
		"dir/":                              {"", "dir/"},
	} {
		if got := pathParts(in); got != want {
			t.Errorf("pathParts(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestOverviewAnswer(t *testing.T) {
	item := func(l string) Attention { return Attention{Level: l} }
	for want, at := range map[string][]Attention{
		"":                       nil,
		"1 thing needs you now.": {item(lvlUrgent)},
		"Nothing is urgent. 2 things are worth a look when you have time.": {item(lvlSoon), item(lvlNote)},
		"1 thing needs you now, and 2 more can wait. Work from the top.":   {item(lvlUrgent), item(lvlSoon), item(lvlNote)},
	} {
		if got := (Overview{Attention: at}).Answer(); got != want {
			t.Errorf("Answer = %q, want %q", got, want)
		}
	}
}
