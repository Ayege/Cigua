package console

import (
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// Overview is the landing page (ADR-0052). Its one question is "what needs a
// person now, and how protected are we?": the attention list answers the
// first half, posture, findings, coverage and the riskiest assets the second.
type Overview struct {
	Coverage     Coverage
	FailingTotal int
	LatestRisk   *int
	LatestPassed *bool
	BlockRate    float64 // share of verdicts that blocked (with metrics)
	Total        float64
	Hourly       []Bar
	Chart        Chart  // the same hours as an SVG column chart
	Top          []HBar // most frequent detections in the metrics window
	Pending      int    // -1: approvals not configured or unreachable
	Quarantined  int    // -1: unknown; the cold-start hold is not counted
	Held         bool   // a guard holds every agent until it has read the quarantine store
	Firing       int    // alert rules firing; -1: unknown
	Unpolicied   int    // inventoried agents without an AgentPolicy
	Agents       int    // inventoried agents
	Attention    []Attention
	Posture      Posture
	Findings     FindingCounts
	Riskiest     []RiskyAsset
	RiskMeasured bool     // inventory or posture results are connected
	AllClear     []string // measured good news, said in one quiet line
	Setup        []Source // sources still to connect (the setup strip)
	Connected    int
	SetupTotal   int
	SetupHidden  bool // the user hid the setup strip (cookie)
}

// Covered is the number of detection ids that meet target or are decided
// by a deterministic control: the coverage figure the overview leads with.
func (o Overview) Covered() int {
	return o.Coverage.Counts[StatusMeets] + o.Coverage.Counts[StatusDeterministic]
}

// GateFailed reports whether the latest red-team gate failed; the attention
// list then carries the risk, so the posture panel does not repeat it.
// Answer is the overview's first sentence: how many things need a person and
// how many of them cannot wait. It is empty when nothing needs anyone, and the
// page then says so in its own words.
func (o Overview) Answer() string {
	n, urgent := len(o.Attention), 0
	for _, a := range o.Attention {
		if a.Level == lvlUrgent {
			urgent++
		}
	}
	switch {
	case n == 0:
		return ""
	case urgent == 0:
		return "Nothing is urgent. " + plural(n, "thing is", "things are") + " worth a look when you have time."
	case urgent == n:
		return plural(urgent, "thing needs", "things need") + " you now."
	default:
		return plural(urgent, "thing needs", "things need") + " you now, and " + plural(n-urgent, "more", "more") + " can wait. Work from the top."
	}
}

func (o Overview) GateFailed() bool { return o.LatestPassed != nil && !*o.LatestPassed }

// Posture is the share of evaluated posture checks that pass, and the
// failing checks by severity. With no posture results it is not measured,
// and the page says so instead of showing a score.
type Posture struct {
	Measured                  bool
	Checks, Pass, Other, Fail int // Other: warn and error results
	Score                     int // percent passing, rounded down so a failure never reads 100
	BySeverity                []HBar
}

// FindingCounts are the findings store's counts by severity over Window.
type FindingCounts struct {
	Measured bool // the store answered
	Error    string
	Window   string
	Total    int
	Href     string // every finding in the window
	Rows     []HBar // critical first; severities with no finding are left out
}

// RiskyAsset is one row of the riskiest-assets list: an inventoried asset
// with a known advisory, or a resource with failing posture checks.
type RiskyAsset struct {
	Name, Kind, Reason, Href, Severity string
	fails                              int
}

// overviewWindow is the findings window of the overview.
const overviewWindow = "7d"

// BuildOverview summarizes the snapshot. advisories are the threat intel
// feed's (nil without one); they mark inventoried packages as risky.
func BuildOverview(cat *domain.Catalog, snap Snapshot, advisories []domain.Advisory) Overview {
	o := Overview{Coverage: BuildCoverage(cat, snap), Pending: -1, Quarantined: -1, Firing: -1}
	o.Posture = buildPosture(snap.Findings)
	o.FailingTotal = o.Posture.Fail
	var last time.Time
	for _, c := range snap.Campaigns {
		if c.Status.LastRun != nil && c.Status.LastRun.After(last) {
			last = c.Status.LastRun.Time
			o.LatestRisk, o.LatestPassed = c.Status.RiskScore, c.Status.Passed
		}
	}
	if m := snap.Metrics; m != nil {
		for _, v := range m.Verdicts {
			o.Total += v
		}
		if o.Total > 0 {
			o.BlockRate = m.Verdicts["block"] / o.Total
		}
		o.Hourly = bars(m.Hourly)
		o.Chart = columns(m.Hourly)
		o.Top = topDetections(cat, m)
	}
	for _, a := range snap.Assets {
		if a.Spec.Kind == "agent" {
			o.Agents++
		}
	}
	o.Riskiest = riskiest(snap, advisories, 5)
	o.RiskMeasured = len(snap.Assets) > 0 || o.Posture.Measured
	return o
}

func buildPosture(results []ReportResult) Posture {
	var p Posture
	fails := map[string]int{}
	for _, f := range results {
		switch f.Result {
		case "pass":
			p.Pass++
		case resultFail:
			p.Fail++
			fails[sevKey(f.Severity)]++
		case resultWarn, "error":
			p.Other++
		}
	}
	p.Checks = p.Pass + p.Other + p.Fail
	p.Measured = p.Checks > 0
	if p.Measured {
		p.Score = p.Pass * 100 / p.Checks
	}
	var rows []HBar
	for _, k := range append(severityKeys, "none") {
		if n := fails[k]; n > 0 {
			href := "/inventory?result=fail"
			if k != "none" {
				href += "&severity=" + k
			}
			rows = append(rows, HBar{Key: k, Label: sevLabel(k), Href: href, Count: n})
		}
	}
	p.BySeverity = hbars(rows)
	return p
}

// buildFindingCounts turns the store's severity facet into the overview's
// bars, each linked to the findings list it counts.
func buildFindingCounts(facets map[string][]domain.FacetCount, window string) FindingCounts {
	f := FindingCounts{Measured: true, Window: window, Href: "/findings?q=" + url.QueryEscape("since:"+window)}
	by := map[string]int{}
	for _, c := range facets[keySeverity] {
		by[sevKey(c.Value)] += c.Count
		f.Total += c.Count
	}
	var rows []HBar
	for _, k := range severityKeys {
		if n := by[k]; n > 0 {
			rows = append(rows, HBar{Key: k, Label: sevLabel(k), Count: n,
				Href: "/findings?q=" + url.QueryEscape("severity:"+k+" since:"+window)})
		}
	}
	f.Rows = hbars(rows)
	return f
}

// riskiest ranks assets by their worst problem: a malicious package or a
// known advisory, then failing posture checks (most severe, then most).
func riskiest(snap Snapshot, advisories []domain.Advisory, n int) []RiskyAsset {
	byHref := map[string]*RiskyAsset{}
	var order []string
	put := func(r RiskyAsset) {
		if cur, ok := byHref[r.Href]; ok {
			cur.Reason += ", " + strings.ToLower(r.Reason[:1]) + r.Reason[1:]
			cur.fails += r.fails
			if sevRank[sevKey(r.Severity)] > sevRank[sevKey(cur.Severity)] {
				cur.Severity = r.Severity
			}
			return
		}
		byHref[r.Href] = &r
		order = append(order, r.Href)
	}
	assetHref := func(ns, name string) string {
		return "/inventory/asset?" + url.Values{"ns": {ns}, "name": {name}}.Encode()
	}
	for _, a := range annotate(snap.Assets, advisories) {
		p := a.Spec.Properties
		href := assetHref(a.Namespace, a.Spec.Name)
		switch {
		case p[app.PropMalicious] == "true":
			put(RiskyAsset{Name: a.Spec.Name, Kind: kindLabel(a.Spec.Kind), Reason: "Malicious package", Href: href, Severity: sevCritical})
		case p[app.PropAdvisories] != "":
			sev := p[app.PropAdvSeverity]
			if sevKey(sev) == "none" {
				sev = "high"
			}
			ids := strings.Split(p[app.PropAdvisories], ",")
			put(RiskyAsset{Name: a.Spec.Name, Kind: kindLabel(a.Spec.Kind), Reason: plural(len(ids), "known vulnerability", "known vulnerabilities"),
				Href: href, Severity: sev})
		}
	}
	type group struct {
		worst string
		n     int
	}
	groups := map[string]*group{}
	var resources []string
	for _, f := range snap.Findings {
		if f.Result != resultFail || f.Resource == "" {
			continue
		}
		g, ok := groups[f.Resource]
		if !ok {
			g = &group{worst: f.Severity}
			groups[f.Resource] = g
			resources = append(resources, f.Resource)
		}
		g.n++
		if sevRank[sevKey(f.Severity)] > sevRank[sevKey(g.worst)] {
			g.worst = f.Severity
		}
	}
	for _, res := range resources {
		g := groups[res]
		kind, name, ok := strings.Cut(res, "/")
		if !ok {
			kind, name = "", res
		}
		href := "/inventory?" + url.Values{"result": {resultFail}, "q": {res}}.Encode()
		// The asset page lists the posture results that name it.
		for _, a := range snap.Assets {
			if a.Spec.Name != "" && strings.Contains(res, a.Spec.Name) {
				href, name, kind = assetHref(a.Namespace, a.Spec.Name), a.Spec.Name, kindLabel(a.Spec.Kind)
				break
			}
		}
		put(RiskyAsset{Name: name, Kind: kind, Reason: plural(g.n, "failing check", "failing checks"), Href: href, Severity: sevKey(g.worst), fails: g.n})
	}
	out := make([]RiskyAsset, 0, len(order))
	for _, h := range order {
		out = append(out, *byHref[h])
	}
	sort.SliceStable(out, func(i, j int) bool {
		if a, b := sevRank[sevKey(out[i].Severity)], sevRank[sevKey(out[j].Severity)]; a != b {
			return a > b
		}
		return out[i].fails > out[j].fails
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// kindLabels are kinds and categories whose words are not the key in
// sentence case.
var kindLabels = map[string]string{"agents_md": "AGENTS.md", "multi_turn": "Multi-turn", "builtin": "Built-in"}

// acronyms are words of a key that read in capitals.
var acronyms = map[string]string{"mcp": "MCP", "url": "URL", "sql": "SQL", "ai": "AI", "a2a": "A2A", "llm": "LLM", "api": "API"}

// kindLabel is an asset kind or a category in words: "mcp_server" -> "MCP
// server", "malicious_url" -> "Malicious URL".
func kindLabel(k string) string {
	if l, ok := kindLabels[k]; ok {
		return l
	}
	words := strings.Split(k, "_")
	for i, w := range words {
		if a, ok := acronyms[w]; ok {
			words[i] = a
		}
	}
	return upperFirst(strings.Join(words, " "))
}

// optionLabel is the word a select shows for a filter value of key. Names
// people chose (actors, suites, detectors) are shown as written.
func optionLabel(key, value string) string {
	switch key {
	case "status", keyResult:
		return statusLabel(value)
	case keySeverity:
		return sevLabel(value)
	case "kind", fieldCategory:
		return kindLabel(value)
	case "source": // a library name, shown as written except the built-in one
		if l, ok := kindLabels[value]; ok {
			return l
		}
	}
	return value
}

// allClear lists the measured checks that came back zero, for one quiet
// line under the attention list. Unknown values (-1) are left out: those
// sources belong in the setup strip, not in good news.
func allClear(o Overview) []string {
	var out []string
	if o.Pending == 0 {
		out = append(out, "no tool call waits for approval")
	}
	if o.Quarantined == 0 && !o.Held {
		out = append(out, "no agent is quarantined")
	}
	if o.Firing == 0 {
		out = append(out, "no alert rule is firing")
	}
	if o.Agents > 0 && o.Unpolicied == 0 {
		out = append(out, "every agent has a policy")
	}
	if o.Posture.Measured && o.Posture.Fail == 0 {
		out = append(out, "no posture check fails")
	}
	if o.LatestPassed != nil && *o.LatestPassed {
		out = append(out, "the latest red-team gate passed")
	}
	return out
}

// joinAnd joins words as a sentence list: "a, b and c".
func joinAnd(words []string) string {
	switch len(words) {
	case 0:
		return ""
	case 1:
		return words[0]
	}
	return strings.Join(words[:len(words)-1], ", ") + " and " + words[len(words)-1]
}

// topDetections are the metrics window's most frequent detection ids, named
// from the catalog.
func topDetections(cat *domain.Catalog, m *Metrics) []HBar {
	var rows []HBar
	for _, c := range m.TopDetections {
		label := c.Label
		if cat != nil {
			if e, ok := cat.Lookup(domain.DetectionID(c.Label)); ok && e.Title != "" {
				label = e.Title
			}
		}
		rows = append(rows, HBar{Key: c.Label, Label: label, Count: int(c.Value),
			Href: "/findings?q=" + url.QueryEscape("detection:"+c.Label+" since:"+m.Window)})
	}
	return hbars(rows)
}

// Chart is a column chart drawn as inline SVG in a 960x120 box: geometry
// is in attributes because the CSP forbids inline styles.
type Chart struct {
	Cols  []Col
	Ticks []string // one per column; empty between the labeled hours
	Peak  float64
}

// Col is one column: the total bar and, inside it, the blocked bar.
type Col struct {
	X, W, Y, H, BY, BH int
	Label              string
	Total, Blocked     float64
}

const chartW, chartH = 960, 120

func columns(bs []Bucket) Chart { return columnsAt(bs, "15:04", "15:04") }

// columnsAt draws the chart with each column's label and its axis ticks in
// the given time layouts (UTC).
func columnsAt(bs []Bucket, layout, tickLayout string) Chart {
	var c Chart
	if len(bs) == 0 {
		return c
	}
	for _, b := range bs {
		c.Peak = max(c.Peak, b.Total)
	}
	slot := chartW / len(bs)
	w := max(1, slot*7/10)
	scale := func(v float64) int {
		if c.Peak <= 0 || v <= 0 {
			return 0
		}
		return max(1, int(v/c.Peak*(chartH-4)+0.5))
	}
	every := max(1, len(bs)/4)
	for i, b := range bs {
		h, bh := scale(b.Total), scale(b.Blocked)
		label := b.Start.UTC().Format(layout)
		c.Cols = append(c.Cols, Col{X: i*slot + (slot-w)/2, W: w, Y: chartH - h, H: h, BY: chartH - bh, BH: bh, Label: label, Total: b.Total, Blocked: b.Blocked})
		tick := ""
		if i%every == 0 {
			tick = b.Start.UTC().Format(tickLayout)
		}
		c.Ticks = append(c.Ticks, tick)
	}
	return c
}

// PeakLabel is the chart's top value, for its axis note.
func (c Chart) PeakLabel() string { return strconv.FormatFloat(c.Peak, 'f', 0, 64) }

// quarantineCounts splits the listing into the agents a person quarantined
// and whether a guard holds every agent (the cold-start hold, which is not
// one quarantined agent).
func quarantineCounts(qs []domain.Quarantine) (n int, held bool) {
	for _, q := range qs {
		if q.HoldsAll() {
			held = true
		} else {
			n++
		}
	}
	return n, held
}
