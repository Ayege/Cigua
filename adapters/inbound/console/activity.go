package console

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ayege/cigua/adapters/present/activity"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// ActivityView is the activity page (ADR-0052): "What happened recently,
// and who or what did it?". Without ?agent= it is the decision log as a
// timeline by day, with the volume of events above it; with ?agent= it is
// that agent's own timeline, findings included.
type ActivityView struct {
	SearchView
	Bar         QueryBar
	Days        []EventDay
	Chart       Chart
	Volume      []Bar  // the chart's numbers
	Step        string // the chart's step in words: "hour", "12 hours", "day"
	Blocked     int    // blocked events matching the query
	BlockedHref string
	Open        *RecordView
	OpenEvent   *Event
	Closed      string // the page without the side panel
	Missing     string // the side panel's record is gone
	// One agent's timeline.
	Agent, Session, Since string
	SinceRanges           []Link
	AllSessions           string // the timeline without its session
}

// Event is one decision, or one finding on an agent's timeline, said as a
// sentence: who or what did it, and to what.
type Event struct {
	UID, Open string
	Time      time.Time
	Kind      string // decision kind, or "finding"
	Label     string // the kind in words
	Icon      string // ev-* class
	Action    string
	Severity  string   // findings
	Says      []Phrase // the sentence
	Lead      string   // the first reason, shown under a held or flagged item
	Actor     string   // who did it, for grouping: "agent|ID", "person|NAME" or "system|"
	Who       Phrase   // who did it, for a group's summary
	Target    string   // the tool or route, for a group's summary
	Item      *ActivityItem
	Current   bool
}

// Text is the sentence as plain text.
func (e Event) Text() string {
	var b strings.Builder
	for _, p := range e.Says {
		b.WriteString(p.Text)
	}
	return b.String()
}

// Phrase is a piece of a sentence: Strong for a name, Title for its id.
type Phrase struct {
	Text, Title string
	Strong      bool
}

// EventGroup is a run of like events (same day, kind and actor) folded
// into one line ("bot made 42 tool calls"), or a single event.
type EventGroup struct {
	Lead     Event // the newest event; the only one when N is 1
	N        int
	Says     []Phrase // the group's summary
	Verdicts string   // "40 allowed, 2 blocked"
	Worst    string   // the most severe verdict in the group
	Events   []Event
	First    time.Time // the oldest event
}

// Open says that the side panel shows an event of the group, so the group is
// unfolded.
func (g EventGroup) Open() bool {
	return slices.ContainsFunc(g.Events, func(e Event) bool { return e.Current })
}

// EventDay is one day of the timeline.
type EventDay struct {
	Label  string
	Groups []EventGroup
}

// foldAt is the shortest run of like events folded into one line.
const foldAt = 3

// activityTabs are the activity page's default views.
var activityTabs = []queryTab{
	{"Last 24 hours", since24h},
	{"Blocked", "action:block since:7d"},
	{"Held for approval", "kind:approval_requested since:7d"},
	{"Changes by people", "kind:approval_decided,grant_created,quarantined,released,suppression_created,suppression_removed since:7d"},
}

// activityCols are the decision columns the timeline reads.
var activityCols = []string{fieldKind, fieldAction, fieldControl, fieldAgent, fieldActor, fieldDecidedBy, "tool", "server", "route", fieldDetection, "detector", fieldSession, "uid"}

// Decision kinds the page names (core/domain.DecisionKind).
const (
	evFinding   = "finding"
	evToolCall  = "tool_call"
	evInspect   = "inspection"
	evAskApp    = "approval_requested"
	evDecided   = "approval_decided"
	evUsedApp   = "approval_used"
	evGrant     = "grant_created"
	evUsedGrant = "grant_used"
	evPlan      = "plan_submitted"
	evQuar      = "quarantined"
	evRelease   = "released"
	evQuarEnd   = string(domain.KindQuarantineEnded)
	evPlayRun   = string(domain.KindPlaybookRun)
	evPlayDry   = string(domain.KindPlaybookDryRun)
	evPlayLimit = string(domain.KindPlaybookLimited)
	evScanFail  = string(domain.KindScanFailed)
	evDelegated = string(domain.KindA2ADelegated)
	evMute      = "suppression_created"
	evUnmute    = "suppression_removed"
	evAlert     = "alert_fired"
	evSent      = "alert_delivered"
	evNotSent   = "alert_delivery_failed"
	evShadow    = "shadow_disagreement"
	evBench     = "bench_regression"
	actBlock    = "block"
	actAllow    = "allow"
)

// Words the page repeats.
const (
	since24h      = "since:24h"
	labelDecision = "Decision"
	// labelDecidedBy names who or what made a decision.
	labelDecidedBy = "Decided by"
	iconApproval   = "ev-approval"
	iconAlert      = "ev-alert"
)

// eventKinds name each kind (label, noun for one and for many) and its
// icon.
var eventKinds = map[string]struct{ label, one, noun, icon string }{
	evFinding:   {"Finding", evFinding, "findings", "ev-finding"},
	evToolCall:  {"Tool call", "tool call", "tool calls", "ev-tool"},
	evInspect:   {"Inspection", "inspection", "inspections", "ev-inspect"},
	evAskApp:    {"Approval requested", "approval request", "approval requests", iconApproval},
	evDecided:   {"Approval decided", "approval decision", "approval decisions", iconApproval},
	evUsedApp:   {"Approved call", "approved call", "approved calls", iconApproval},
	evGrant:     {"Temporary access granted", "grant", "grants", "ev-grant"},
	evUsedGrant: {"Call under a grant", "call under a grant", "calls under a grant", "ev-grant"},
	evPlan:      {"Plan submitted", "plan", "plans", "ev-plan"},
	evQuar:      {"Agent quarantined", "quarantine", "quarantines", "ev-lock"},
	evRelease:   {"Agent released", "release", "releases", "ev-unlock"},
	evQuarEnd:   {"Quarantine ended", "quarantine that ended", "quarantines that ended", "ev-lock"},
	evPlayRun:   {"Playbook acted", "playbook run", "playbook runs", iconAlert},
	evPlayDry:   {"Playbook dry run", "playbook dry run", "playbook dry runs", iconAlert},
	evPlayLimit: {"Playbook rate limited", "rate-limited playbook", "rate-limited playbooks", iconAlert},
	evScanFail:  {"Scan failed", "failed scan", "failed scans", "ev-inspect"},
	evDelegated: {"Delegated A2A call", "delegated A2A call", "delegated A2A calls", iconApproval},
	evMute:      {"Alerts muted", "mute", "mutes", "ev-mute"},
	evUnmute:    {"Mute ended", "ended mute", "ended mutes", "ev-mute"},
	evAlert:     {"Alert fired", "alert fired", "alerts fired", iconAlert},
	evSent:      {"Alert delivered", "alert delivered", "alerts delivered", iconAlert},
	evNotSent:   {"Alert not delivered", "failed alert delivery", "failed alert deliveries", iconAlert},
	evShadow:    {"Shadow detector disagreed", "shadow disagreement", "shadow disagreements", "ev-detector"},
	evBench:     {"Benchmark regression", "benchmark regression", "benchmark regressions", "ev-detector"},
}

// personKinds are changes a person made: their actor is the person.
var personKinds = map[string]bool{evDecided: true, evGrant: true, evQuar: true, evRelease: true, evMute: true, evUnmute: true}

// systemKinds are events of Cigua itself: no agent or person did them.
var systemKinds = map[string]bool{evAlert: true, evSent: true, evNotSent: true, evShadow: true, evBench: true,
	evQuarEnd: true, evPlayRun: true, evPlayDry: true, evPlayLimit: true, evScanFail: true}

// eventLabel names a decision kind ("Tool call").
func eventLabel(k string) string {
	if e, ok := eventKinds[k]; ok {
		return e.label
	}
	return kindLabel(k)
}

// controlLabel names the control that decided.
func controlLabel(c string) string {
	switch c {
	case "flow":
		return "Flow rule"
	case "policy":
		return "Policy"
	case "approval":
		return "Approver"
	case "detector":
		return "Detector"
	}
	return c
}

// actionOrder ranks verdicts from least to most severe.
var actionOrder = []string{actAllow, "flag", "redact", "require_approval", actBlock}

func actionRank(a string) int {
	for i, x := range actionOrder {
		if x == a {
			return i
		}
	}
	return -1
}

func (s *Server) activity(r *http.Request, _ *Snapshot, _ user) any {
	q := r.URL.Query()
	if agent := strings.TrimSpace(q.Get("agent")); agent != "" {
		return s.agentTimeline(r, agent)
	}
	from, to := q.Get("from"), q.Get("to")
	if from != "" || to != "" {
		base := q.Get("q")
		if base == "" && q.Get("view") == "" {
			base = since24h
		}
		q.Set("q", withRange(base, from, to))
		q.Del("from")
		q.Del("to")
		r.URL.RawQuery = q.Encode()
	}
	sv := s.search(r, collDecisions, activityCols...)
	v := ActivityView{SearchView: sv}
	v.Bar = s.queryBar("/activity", sv, q, activityTabs, []string{keyView}, fieldAction)
	v.Bar.Noun, v.Bar.NounOne, v.Bar.Placeholder = "events", "event", "Search events, or type tool:refund"
	if !sv.Configured || sv.Error != "" {
		return v
	}
	base := url.Values{}
	for _, k := range v.Bar.Keep {
		base.Set(k[0], k[1])
	}
	now := s.now()
	events := s.decisionEvents(sv, withQuery(base, q), q.Get("open"))
	v.Bar.Shown = len(events)
	v.Days = groupEvents(events, now)
	for _, g := range sv.Facets {
		if g.Field != fieldAction {
			continue
		}
		for _, c := range g.Values {
			if c.Value == actBlock {
				v.Blocked = c.Count
			}
		}
	}
	v.BlockedHref = "/activity" + qset(base, "q", strings.TrimSpace(sv.Query+" action:block"))
	v.Chart, v.Volume, v.Step = s.volume(r.Context(), sv, now)
	v.Closed = strings.TrimSuffix("/activity"+qset(q, "open", ""), "?") + rowAnchor(q.Get("open"))
	if uid := q.Get("open"); uid != "" {
		rec, missing := s.readRecord(r.Context(), collDecisions, uid)
		if missing != "" {
			v.Missing = missing
		} else {
			v.Open = &rec
			for _, e := range events {
				if e.UID == uid {
					v.OpenEvent = &e
					break
				}
			}
			if v.OpenEvent == nil {
				e := Event{UID: uid, Label: labelDecision}
				for _, f := range rec.Fields {
					if f[0] == fieldKind {
						e.Label = eventLabel(f[1])
					}
				}
				e.Says = []Phrase{{Text: e.Label}}
				v.OpenEvent = &e
			}
		}
	}
	return v
}

// agentTimeline is one agent's decisions and findings (ADR-0029).
func (s *Server) agentTimeline(r *http.Request, agent string) ActivityView {
	q := r.URL.Query()
	v := ActivityView{Agent: agent, Session: strings.TrimSpace(q.Get("session")), Since: q.Get(fieldSince)}
	v.Configured = true
	if v.Since == "" {
		v.Since = "24h"
	}
	for _, d := range searchRanges {
		v.SinceRanges = append(v.SinceRanges, Link{Label: d, Href: "/activity" + qset(q, fieldSince, d), Current: d == v.Since})
	}
	v.AllSessions = "/activity" + qset(q, "session", "")
	items, err := s.Data.Activity(r.Context(), v.Agent, v.Session, v.Since)
	switch {
	case errors.Is(err, ErrNotConfigured):
		v.Configured = false
	case err != nil:
		v.Error = err.Error()
	default:
		events := make([]Event, 0, len(items))
		for i := range items {
			events = append(events, s.itemEvent(&items[i]))
		}
		v.Days = groupEvents(events, s.now())
	}
	return v
}

// decisionEvents reads the store's table into events.
func (s *Server) decisionEvents(sv SearchView, links url.Values, open string) []Event {
	col := map[string]int{}
	for i, h := range sv.Table.Header {
		col[h] = i
	}
	out := make([]Event, 0, len(sv.Table.Rows))
	for _, row := range sv.Table.Rows {
		get := func(k string) string {
			if i, ok := col[k]; ok && i < len(row) {
				return row[i]
			}
			return ""
		}
		e := sayEvent(get(fieldKind), get(fieldAction), get(fieldAgent), activity.Doer(get(fieldActor), get(fieldDecidedBy)), get("tool"), get("server"), get("route"), get("detector"), false)
		e.UID = get("uid")
		for _, layout := range []string{time.RFC3339, TableTime} {
			if t, err := time.Parse(layout, get("time")); err == nil {
				e.Time = t
				break
			}
		}
		if e.UID != "" {
			e.Open = "/activity" + qset(links, "open", e.UID) + rowAnchor(e.UID)
			e.Current = e.UID == open
		}
		out = append(out, e)
	}
	return out
}

// itemEvent says one timeline item; the agent is the page's subject, so
// sentences about it leave it out.
func (s *Server) itemEvent(it *ActivityItem) Event {
	if it.Type == evFinding {
		e := Event{Kind: evFinding, Label: eventLabel(evFinding), Icon: eventKinds[evFinding].icon, Action: it.Action, Severity: it.Severity,
			Time: it.Time, Item: it, Target: it.Detection}
		e.Says = []Phrase{{Text: s.findingTitle(it.Detection), Strong: true}, {Text: " detected"}}
		return e
	}
	e := sayEvent(it.Kind, it.Action, "", it.Actor, it.Tool, it.Server, "", "", true)
	e.Time, e.Item = it.Time, it
	if why := it.Explanation.Why; len(why) > 0 && (len(it.Flags) > 0 || it.Action != actAllow) {
		e.Lead = why[0]
	}
	return e
}

// sayEvent builds the sentence for a decision. self leaves the agent out
// (the page is about it).
func sayEvent(kind, action, agent, actor, tool, server, route, detector string, self bool) Event {
	k, ok := eventKinds[kind]
	if !ok {
		k.label, k.icon = kindLabel(kind), "ev-other"
		if kind == "" {
			k.label = labelDecision
		}
	}
	e := Event{Kind: kind, Label: k.label, Icon: k.icon, Action: action, Target: tool}
	ag := Phrase{Text: agentName(agent), Title: agent, Strong: true}
	if agent == "" {
		ag = Phrase{Text: "an unnamed agent", Strong: true}
	}
	who := Phrase{Text: actor, Strong: true}
	if actor == "" {
		who = Phrase{Text: "Someone", Strong: true}
	}
	tl := Phrase{Text: tool, Strong: true}
	if tool == "" {
		tl = Phrase{Text: "a tool", Strong: true}
	}
	on := func(p []Phrase) []Phrase {
		if server != "" {
			return append(p, Phrase{Text: " on " + server})
		}
		return p
	}
	// subj starts a sentence with the agent, unless the page is about it.
	subj := func(rest ...Phrase) []Phrase {
		if self {
			rest[0].Text = upperFirst(strings.TrimLeft(rest[0].Text, " "))
			return rest
		}
		return append([]Phrase{ag}, rest...)
	}
	switch {
	case personKinds[kind]:
		e.Actor, e.Who = "person|"+actor, who
	case systemKinds[kind]:
		e.Actor = "system|"
	case self:
		e.Actor = "agent|"
	default:
		e.Actor, e.Who = "agent|"+agent, ag
	}
	switch kind {
	case evToolCall:
		e.Says = on(subj(Phrase{Text: " called "}, tl))
	case evInspect:
		e.Says = []Phrase{{Text: "Inspected traffic"}}
		if !self {
			e.Says = append(e.Says, Phrase{Text: " from "}, ag)
		}
		if route != "" {
			e.Says = append(e.Says, Phrase{Text: " on route " + route})
			e.Target = route
		}
	case evAskApp:
		e.Says = on(subj(Phrase{Text: " asked to call "}, tl))
	case evDecided:
		verb := " decided on a call to "
		switch action {
		case actAllow:
			verb = " approved a call to "
		case actBlock:
			verb = " denied a call to "
		}
		e.Says = []Phrase{who, {Text: verb}, tl}
		if !self && agent != "" {
			e.Says = append(e.Says, Phrase{Text: " by "}, ag)
		}
	case evUsedApp:
		e.Says = on(subj(Phrase{Text: " made an approved call to "}, tl))
	case evGrant:
		e.Says = []Phrase{who, {Text: " gave "}}
		if self {
			e.Says = append(e.Says, Phrase{Text: "this agent"})
		} else {
			e.Says = append(e.Says, ag)
		}
		e.Says = append(e.Says, Phrase{Text: " temporary access"})
		if tool != "" {
			e.Says = append(e.Says, Phrase{Text: " to "}, tl)
		}
	case evUsedGrant:
		e.Says = subj(Phrase{Text: " called "}, tl, Phrase{Text: " under a temporary grant"})
	case evPlan:
		e.Says = subj(Phrase{Text: " submitted a plan"})
	case evQuar, evRelease:
		verb := " quarantined "
		if kind == evRelease {
			verb = " released "
		}
		e.Says = []Phrase{who, {Text: verb}}
		if self {
			e.Says = append(e.Says, Phrase{Text: "this agent"})
		} else {
			e.Says = append(e.Says, ag)
		}
	case evQuarEnd:
		// One of several quarantines ended: the agent is not released.
		e.Says = []Phrase{{Text: "One quarantine of "}, thisAgent(self, ag), {Text: " ended; another still holds it"}}
	case evPlayRun:
		e.Says = []Phrase{{Text: "A response playbook acted on "}, thisAgent(self, ag)}
	case evPlayDry:
		e.Says = []Phrase{{Text: "A response playbook would have acted on "}, thisAgent(self, ag), {Text: " (dry run: nothing changed)"}}
	case evPlayLimit:
		e.Says = []Phrase{{Text: "A response playbook was triggered past its rate limit and did nothing"}}
	case evScanFail:
		e.Says = []Phrase{{Text: "A requested scan did not complete: the artifact is not known to be clean"}}
	case evDelegated:
		e.Says = subj(Phrase{Text: " called another agent under a delegation"})
	case evMute:
		e.Says = []Phrase{who, {Text: " muted alerts"}}
	case evUnmute:
		e.Says = []Phrase{who, {Text: " ended a mute"}}
	case evAlert:
		e.Says = []Phrase{{Text: "An alert rule fired"}}
	case evSent:
		e.Says = []Phrase{{Text: "An alert was delivered"}}
	case evNotSent:
		e.Says = []Phrase{{Text: "An alert could not be delivered"}}
	case evShadow:
		e.Says = []Phrase{{Text: "Shadow detector "}, {Text: detector, Strong: true}, {Text: " would have decided differently"}}
		e.Target = detector
	case evBench:
		e.Says = []Phrase{{Text: "A benchmark run of "}, {Text: detector, Strong: true}, {Text: " failed its gate"}}
		e.Target = detector
	default:
		e.Says = []Phrase{{Text: e.Label}}
	}
	return e
}

// thisAgent names the agent a sentence is about: "this agent" on its own
// page.
func thisAgent(self bool, ag Phrase) Phrase {
	if self {
		return Phrase{Text: "this agent"}
	}
	return ag
}

// groupEvents splits newest-first events into days and folds each run of
// related events (same day and same actor: an agent, a person or Cigua)
// of foldAt or more into one line.
func groupEvents(events []Event, now time.Time) []EventDay {
	var days []EventDay
	for i := 0; i < len(events); {
		e := events[i]
		label := dayLabel(e.Time, now)
		if len(days) == 0 || days[len(days)-1].Label != label {
			days = append(days, EventDay{Label: label})
		}
		j := i + 1
		for j < len(events) && dayLabel(events[j].Time, now) == label && events[j].Actor == e.Actor {
			j++
		}
		d := &days[len(days)-1]
		if j-i < foldAt {
			for _, x := range events[i:j] {
				d.Groups = append(d.Groups, EventGroup{Lead: x, N: 1, Worst: x.Action, Events: []Event{x}, First: x.Time})
			}
		} else {
			d.Groups = append(d.Groups, fold(events[i:j]))
		}
		i = j
	}
	return days
}

// fold summarizes a run of related events: "bot made 42 tool calls to
// refund", or "9 events from bot: 3 tool calls, 3 approval requests and
// 3 inspections".
func fold(run []Event) EventGroup {
	lead := run[0]
	g := EventGroup{Lead: lead, N: len(run), Events: run, First: run[len(run)-1].Time}
	counts, kinds := map[string]int{}, map[string]int{}
	var order []string
	targets := map[string]bool{}
	for _, e := range run {
		counts[e.Action]++
		if kinds[e.Kind] == 0 {
			order = append(order, e.Kind)
		}
		kinds[e.Kind]++
		targets[e.Target] = true
		if actionRank(e.Action) > actionRank(g.Worst) {
			g.Worst = e.Action
		}
	}
	var parts []string
	for _, a := range actionOrder {
		if n := counts[a]; n > 0 {
			parts = append(parts, strconv.Itoa(n)+" "+strings.ToLower(verdictLabel(a)))
		}
	}
	g.Verdicts = strings.Join(parts, ", ")
	noun := func(kind string, n int) string {
		k, ok := eventKinds[kind]
		if !ok {
			k.one, k.noun = strings.ToLower(eventLabel(kind))+" event", strings.ToLower(eventLabel(kind))+" events"
		}
		return plural(n, k.one, k.noun)
	}
	who, person := lead.Who, strings.HasPrefix(lead.Actor, "person|")
	by := func(head string) []Phrase {
		switch {
		case who.Text == "":
			return []Phrase{{Text: upperFirst(head)}}
		case person:
			return []Phrase{{Text: upperFirst(head) + " by "}, who}
		}
		return []Phrase{{Text: upperFirst(head) + " from "}, who}
	}
	if len(order) > 1 {
		var each []string
		for _, k := range order {
			each = append(each, noun(k, kinds[k]))
		}
		head := strconv.Itoa(len(run)) + " events"
		if person {
			head = strconv.Itoa(len(run)) + " changes"
		}
		g.Says = append(by(head), Phrase{Text: ": " + joinAnd(each)})
		return g
	}
	if lead.Kind == evToolCall && who.Text != "" {
		g.Says = []Phrase{who, {Text: " made " + noun(lead.Kind, len(run))}}
	} else {
		g.Says = by(noun(lead.Kind, len(run)))
	}
	switch {
	case len(targets) == 1 && lead.Target != "":
		g.Says = append(g.Says, Phrase{Text: " to "}, Phrase{Text: lead.Target, Strong: true})
	case len(targets) > 1:
		g.Says = append(g.Says, Phrase{Text: " to " + strconv.Itoa(len(targets)) + " " + targetNoun(lead.Kind)})
	}
	return g
}

// targetNoun names what a kind's events go to.
func targetNoun(kind string) string {
	switch kind {
	case evInspect:
		return "routes"
	case evShadow, evBench:
		return "detectors"
	case evFinding:
		return "detections"
	}
	return "tools"
}

// dayLabel names a day: Today, Yesterday or the date (UTC).
func dayLabel(t, now time.Time) string {
	d, n := t.UTC().Format(time.DateOnly), now.UTC()
	switch d {
	case n.Format(time.DateOnly):
		return "Today"
	case n.AddDate(0, 0, -1).Format(time.DateOnly):
		return "Yesterday"
	}
	if t.UTC().Year() != n.Year() {
		return t.UTC().Format("Monday 2 January 2006")
	}
	return t.UTC().Format("Monday 2 January")
}

// volumeWorkers bounds the chart's concurrent store calls.
const volumeWorkers = 6

// volume counts the query's events per step for the chart, with one facet
// call on the verdict per step, so each column is exact. A saved view, a
// custom range or a query without a since: range draws no chart.
func (s *Server) volume(ctx context.Context, sv SearchView, now time.Time) (Chart, []Bar, string) {
	if sv.View != "" {
		return Chart{}, nil, ""
	}
	terms, err := app.SplitQuery(sv.Query)
	if err != nil {
		return Chart{}, nil, ""
	}
	var span time.Duration
	for _, t := range terms {
		switch t.Field {
		case fieldUntil:
			return Chart{}, nil, ""
		case fieldSince:
			span = spanOf(t.Value)
		}
	}
	if span < 10*time.Minute {
		return Chart{}, nil, ""
	}
	n := 24
	switch {
	case span <= time.Hour:
		n = 12
	case span > 7*24*time.Hour:
		n = 30
	case span > 24*time.Hour:
		n = 14
	}
	step := (span / time.Duration(n)).Truncate(time.Minute)
	if step < time.Minute {
		// since:10m or 11m: steps under a minute truncate to nothing, and
		// every column but the last would count an empty range.
		return Chart{}, nil, ""
	}
	rest := stripTime(sv.Query)
	start := now.UTC().Truncate(step).Add(-time.Duration(n-1) * step)
	buckets := make([]Bucket, n)
	failed := false
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, volumeWorkers)
	for i := range n {
		from := start.Add(time.Duration(i) * step)
		query := rest + " since:" + from.Format(time.RFC3339)
		if i < n-1 {
			query += " until:" + from.Add(step).Format(time.RFC3339)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			fs, err := s.Data.Facets(ctx, Search{Collection: collDecisions, Query: strings.TrimSpace(query), Limit: 1}, []string{fieldAction})
			b := Bucket{Start: from}
			for _, c := range fs[fieldAction] {
				b.Total += float64(c.Count)
				if c.Value == actBlock {
					b.Blocked += float64(c.Count)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			failed = failed || err != nil
			buckets[i] = b
		}()
	}
	wg.Wait()
	if failed {
		return Chart{}, nil, ""
	}
	layout, tick, word := "15:04", "15:04", "hour"
	switch {
	case step >= 24*time.Hour:
		layout, tick, word = "2 Jan", "2 Jan", "day"
	case step >= time.Hour:
		if step > time.Hour {
			word = dur(step)
		}
		if span > 24*time.Hour {
			layout, tick = "2 Jan 15:04", "2 Jan"
		}
	default:
		word = dur(step)
	}
	return columnsAt(buckets, layout, tick), barsAt(buckets, layout), word
}

// spanOf reads a since: duration ("24h", "7d"); 0 for a date or time.
func spanOf(v string) time.Duration {
	if days, ok := strings.CutSuffix(v, "d"); ok {
		n, err := strconv.Atoi(days)
		if err != nil || n <= 0 {
			return 0
		}
		return time.Duration(n) * 24 * time.Hour
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0
	}
	return d
}
