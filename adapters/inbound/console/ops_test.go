package console

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
)

func TestBuildAlertsStatesAndOrder(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	rules := []AlertRule{
		{Name: "never", View: "v-dec", Window: "1h"},
		{Name: "quiet", View: "v-find", Window: "10m", LastFired: now.Add(-time.Hour)},
		{Name: "firing", View: "v-dec", Query: "agent:x", Window: "1h", LastFired: now.Add(-5 * time.Minute)},
		{Name: "bad-window", Window: "soon", LastFired: now.Add(-time.Second)},
		// The evaluator will not fire it again for an hour: it is still firing.
		{Name: "cooling", View: "v-dec", Window: "10m", Cooldown: "1h", LastFired: now.Add(-30 * time.Minute)},
		// Its cooldown is over, so it can fire again: quiet, though within its window.
		{Name: "short-cooldown", View: "v-dec", Window: "1h", Cooldown: "5m", LastFired: now.Add(-10 * time.Minute)},
	}
	sups := []Suppression{
		{Suppression: domain.Suppression{ID: "late", Expires: now.Add(3 * time.Hour)}, Active: true},
		{Suppression: domain.Suppression{ID: "early", Expires: now.Add(time.Hour)}, Active: true},
		{Suppression: domain.Suppression{ID: "gone", Expires: now.Add(-time.Hour)}},
	}
	views := []domain.View{{Name: "v-dec", Collection: "decisions"}, {Name: "v-find", Collection: "findings"}}
	v := BuildAlerts(rules, sups, views, now)
	if v.Firing != 2 || v.Rules[0].Name != "firing" || v.Rules[0].State != "firing" {
		t.Fatalf("firing rules come first: %+v", v.Rules)
	}
	states := map[string]string{}
	for _, r := range v.Rules {
		states[r.Name] = r.State
	}
	if states["never"] != "never" || states["quiet"] != "quiet" || states["bad-window"] != "quiet" ||
		states["cooling"] != "firing" || states["short-cooldown"] != "quiet" {
		t.Fatalf("states: %v", states)
	}
	if v.Rules[0].ViewHref != "/activity?q=agent%3Ax&view=v-dec" {
		t.Fatalf("a decisions view links to the decision log: %q", v.Rules[0].ViewHref)
	}
	if len(v.Active) != 2 || v.Active[0].ID != "early" || len(v.Expired) != 1 {
		t.Fatalf("active suppressions expiring soonest first: %+v", v.Active)
	}
}

func TestAlertsPageStates(t *testing.T) {
	f := newFake()
	f.noStore = true
	_, h := newServer(t, f, Auth{LocalToken: "tok"})
	if b := do(h, "GET", "/alerts", nil, cookie).Body.String(); !strings.Contains(b, "Connect the findings store") || !strings.Contains(b, "--store-api") {
		t.Fatal("without a store the page explains how to connect it")
	}
	_, h = newServer(t, noAlerting{newFake()}, Auth{LocalToken: "tok"})
	if b := do(h, "GET", "/alerts", nil, cookie).Body.String(); !strings.Contains(b, "Alerting is not enabled") || !strings.Contains(b, "-alerts") {
		t.Fatal("a store without rules says how to enable alerting")
	}
}

type noAlerting struct{ *fakeData }

func (noAlerting) Alerts(context.Context) ([]AlertRule, error)         { return nil, ErrNoAlerting }
func (noAlerting) Suppressions(context.Context) ([]Suppression, error) { return nil, ErrNoAlerting }

func TestBuildSourcesMapsWarnings(t *testing.T) {
	v := BuildSources([]SourceInfo{{Key: "config", Configured: true}, {Key: "inventory", Configured: true}, {Key: "audit"}},
		[]string{"AgentPolicies: forbidden", "PolicyReport: timeout", "prometheus: refused"})
	if v.Configured != 2 || len(v.Sources) != 3 {
		t.Fatalf("counts: %+v", v)
	}
	if len(v.Sources[0].Warnings) != 1 || len(v.Sources[1].Warnings) != 1 || len(v.Sources[2].Warnings) != 0 {
		t.Fatalf("each warning belongs to its source: %+v", v.Sources)
	}
	if v.Sources[2].Enable == "" || len(v.Sources[0].Pages) == 0 || v.Sources[0].Pages[0].Href != "/agents" {
		t.Fatalf("sources say how to connect them and which pages use them: %+v", v.Sources)
	}
}

func TestBuildAttention(t *testing.T) {
	now := time.Now()
	snap := newFake().snap
	o := BuildOverview(nil, snap, nil)
	l := live{
		approvals:   []domain.Approval{{ID: "a", Status: domain.ApprovalPending, ExpiresAt: now.Add(2 * time.Minute)}},
		quarantines: []domain.Quarantine{{Agent: "x"}},
		rules:       []AlertRule{{Name: "r", Window: "1h", LastFired: now.Add(-time.Minute)}},
		sups:        []Suppression{{Active: true}},
	}
	items := BuildAttention(o, snap, l, now)
	var text []string
	for _, a := range items {
		text = append(text, a.Level+":"+a.Text)
	}
	joined := strings.Join(text, "\n")
	for _, want := range []string{"bad:1 tool call waits", "bad:1 agent is quarantined", "bad:1 agent has no policy",
		"bad:Red-team gate failed", "bad:1 critical or high posture check fails", "warn:1 alert rule is firing",
		"warn:1 AI system's approval has expired", "info:1 mute hides"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in\n%s", want, joined)
		}
	}
	if items[len(items)-1].Level != "info" || items[0].Level != "bad" {
		t.Fatalf("most severe first:\n%s", joined)
	}
	if got := BuildAttention(Overview{}, Snapshot{}, live{approvalsErr: ErrNotConfigured, qErr: ErrNotConfigured}, now); len(got) != 0 {
		t.Fatalf("nothing to do means an empty list: %+v", got)
	}
}

func TestOverviewAllClear(t *testing.T) {
	_, h := newServer(t, calm{&fakeData{snap: Snapshot{Mode: "local"}, noStore: true}}, Auth{LocalToken: "tok"})
	if b := do(h, "GET", "/", nil, cookie).Body.String(); !strings.Contains(b, "Nothing needs a person right now") {
		t.Fatal("an empty attention list says all clear")
	}
}

// calm has no quarantines.
type calm struct{ *fakeData }

func (calm) Quarantines(context.Context) ([]domain.Quarantine, error) { return nil, nil }

func TestSearchHelpers(t *testing.T) {
	for in, want := range map[string]string{
		"":                       "since:7d",
		"severity>=high":         "severity>=high since:7d",
		"since:24h action:block": "action:block since:7d",
		"a since:1h b":           "a b since:7d",
	} {
		if got := withSince(in, "7d"); got != want {
			t.Fatalf("withSince(%q) = %q, want %q", in, got, want)
		}
	}
	q := url.Values{"status": {"below target"}, "q": {"pi"}, "page": {"3"}, "sort": {"f1"}}
	cs := chips(q, "q", "status", "severity")
	if len(cs) != 2 || cs[1].Key != "status" || strings.Contains(cs[1].Href, "status=") || strings.Contains(cs[1].Href, "page=") || !strings.Contains(cs[1].Href, "q=pi") {
		t.Fatalf("chips remove one filter and reset paging: %+v", cs)
	}
	if sortDir(q, "f1") != "asc" || sortDir(q, "id") != "" || sortDir(url.Values{"sort": {"f1"}, "dir": {"desc"}}, "f1") != "desc" {
		t.Fatal("sortDir")
	}
}

func TestDur(t *testing.T) {
	for in, want := range map[string]string{"1h0m0s": "1h", "10m0s": "10m", "1h30m0s": "1h30m", "45s": "45s", "soon": "soon", "": "", "720h": "30d", "24h0m0s": "1d", "36h": "36h"} {
		if got := dur(in); got != want {
			t.Fatalf("dur(%q) = %q, want %q", in, got, want)
		}
	}
	if dur(1500*time.Microsecond) != "1.5ms" || dur(time.Duration(0)) != "" || dur(90*time.Second) != "1m30s" || dur(1586580600*time.Nanosecond) != "1.59s" {
		t.Fatalf("durations: %q %q %q", dur(1500*time.Microsecond), dur(time.Duration(0)), dur(90*time.Second))
	}
}

func TestAlertLinksToDecisionsRedirect(t *testing.T) {
	_, h := newServer(t, newFake(), Auth{LocalToken: "tok"})
	w := do(h, "GET", "/decisions?q=action%3Ablock+since%3A1h", nil, nil)
	if w.Code != http.StatusFound || w.Header().Get("Location") != "/activity?q=action%3Ablock+since%3A1h" {
		t.Fatalf("alert links to /decisions open the decision log: %d %q", w.Code, w.Header().Get("Location"))
	}
}

func TestFilterAlertsTabs(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	rules := []AlertRule{
		{Name: "hot", Window: "1h", Severity: "high", LastFired: now.Add(-time.Minute)},
		{Name: "calm", Window: "1h", Severity: "low", LastFired: now.Add(-3 * time.Hour)},
		{Name: "new", Window: "1h"},
	}
	sups := []Suppression{
		{Suppression: domain.Suppression{ID: "today", Collection: "findings", By: "amy", Expires: now.Add(2 * time.Hour)}, Active: true},
		{Suppression: domain.Suppression{ID: "later", Collection: "decisions", By: "bob", Expires: now.Add(72 * time.Hour)}, Active: true},
	}
	base := BuildAlerts(rules, sups, nil, now)
	v := FilterAlerts(base, url.Values{}, now)
	if v.Tab != tabFiring || len(v.Rules) != 1 || v.Rules[0].Name != "hot" || v.Active != nil {
		t.Fatalf("a firing rule opens the Firing tab with only firing rules: %s %+v", v.Tab, v.Rules)
	}
	if v.Filters.Views[0].Count != 1 || v.Filters.Views[1].Count != 2 || v.Filters.Views[2].Count != 3 {
		t.Fatalf("tabs count firing rules, active mutes and all rules: %+v", v.Filters.Views)
	}
	if v = FilterAlerts(base, url.Values{"tab": {"rules"}, "severity": {"low"}}, now); len(v.Rules) != 1 || v.Rules[0].Name != "calm" {
		t.Fatalf("All rules filters by severity: %+v", v.Rules)
	}
	if v = FilterAlerts(base, url.Values{"state": {"never"}}, now); v.Tab != tabRules || len(v.Rules) != 1 || v.Rules[0].Name != "new" {
		t.Fatalf("a state filter without a tab opens All rules: %s %+v", v.Tab, v.Rules)
	}
	v = FilterAlerts(base, url.Values{"tab": {"muted"}, "expires": {"24h"}}, now)
	if len(v.Active) != 1 || v.Active[0].ID != "today" || v.Rules != nil || v.Filters.Count() != "1 of 2 mutes" {
		t.Fatalf("Muted filters active mutes by expiry: %+v %q", v.Active, v.Filters.Count())
	}
	if v = FilterAlerts(base, url.Values{"tab": {"muted"}, "by": {"bob"}, "op.by": {"not"}}, now); len(v.Active) != 1 || v.Active[0].ID != "today" {
		t.Fatalf("Muted by takes is not: %+v", v.Active)
	}
	if v = openAlert(base, url.Values{"open": {"mute:later"}}); v.OpenMute == nil || v.OpenMute.ID != "later" || v.Closed != "/alerts" {
		t.Fatalf("?open=mute:ID opens the mute: %+v %q", v.OpenMute, v.Closed)
	}
	if v = openAlert(base, url.Values{"open": {"rule:gone"}, "tab": {"rules"}}); v.Missing == "" || v.Closed != "/alerts?tab=rules" {
		t.Fatalf("an unknown name says so and keeps the tab: %q %q", v.Missing, v.Closed)
	}
}
