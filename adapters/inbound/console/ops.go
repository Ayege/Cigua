package console

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// Operational pages: alerts and suppressions (ADR-0030), data sources, and
// the overview's "needs attention" list.

// UrgentWithin is how close to expiry an approval or suppression is marked
// as urgent.
const UrgentWithin = 5 * time.Minute

// Page names used in several places, and the firing state of a rule.
// Attention levels, most urgent first. The overview shows them as Urgent,
// Soon and Note.
const (
	lvlUrgent = toneBad
	lvlSoon   = toneWarn
	lvlNote   = "info"
)

const (
	pageAgents      = "agents"
	pageDetectors   = "detectors"
	pageInventory   = "inventory"
	pageCompliance  = "compliance"
	pageAudit       = "audit"
	pageIntel       = "intel"
	pageRedteam     = "redteam"
	pageRoutes      = "routes"
	pageSupply      = "supply-chain"
	pageOverview    = "overview"
	pageApprovals   = "approvals"
	pageActivity    = "activity"
	pageQuarantines = "quarantines"
	pagePlugins     = "plugins"
	pageBenchmarks  = "benchmarks"
	pageAsset       = "asset"
	stateFiring     = string(domain.AlertRuleFiring)
)

// AlertRow is an alert rule as the alerts page shows it.
type AlertRow struct {
	AlertRule
	State      string    // domain.AlertRuleState: firing (within its cooldown), quiet, never
	Source     string    // the collection it counts: findings or decisions
	ViewHref   string    // the saved view's records
	QuietUntil time.Time // firing: when the cooldown ends and the rule can fire again
}

// AlertsView is the alerts page (ADR-0052). Its one question: which rules
// are firing, and what have we muted on purpose? A mute is a suppression:
// it hides matching records from alerts, never from enforcement.
type AlertsView struct {
	Rules           []AlertRow
	Firing          int
	Active, Expired []Suppression // Expired: newest first, at most 20
	Configured      bool          // the findings store is configured
	Alerting        bool          // and serves alerting
	Error           string
	Filters         FilterBar
	Tab             string // tabFiring, tabMuted or tabRules
	RulesTotal      int    // rules before filters
	MutedTotal      int    // active mutes before filters
	OpenRule        *AlertRow
	OpenMute        *Suppression
	Closed          string // this page without ?open=
	Missing         string // ?open= names nothing on this page
}

// searchHref links to the records of a collection's query or saved view.
func searchHref(collection, view, query string) string {
	path := "/findings"
	if collection == collDecisions {
		path = "/activity"
	}
	return path + qset(url.Values{}, "view", view, "q", query)
}

// state is the rule's state at now, as the alert evaluator decides it
// (domain.AlertRule.StateAt). A window or cooldown that does not parse
// counts as zero.
func (r AlertRule) state(now time.Time) domain.AlertRuleState {
	w, _ := time.ParseDuration(r.Window)
	c, _ := time.ParseDuration(r.Cooldown)
	return domain.AlertRule{Window: w, Cooldown: c}.StateAt(r.LastFired, now)
}

// BuildAlerts builds the alerts page from the store's rules and suppressions.
func BuildAlerts(rules []AlertRule, sups []Suppression, views []domain.View, now time.Time) AlertsView {
	v := AlertsView{Configured: true, Alerting: true}
	coll := map[string]string{}
	for _, x := range views {
		coll[x.Name] = x.Collection
	}
	for _, r := range rules {
		src := coll[r.View]
		if src == "" {
			src = collFindings
		}
		row := AlertRow{AlertRule: r, State: string(r.state(now)), Source: src, ViewHref: searchHref(coll[r.View], r.View, r.Query)}
		if row.State == stateFiring {
			v.Firing++
			if c, err := time.ParseDuration(r.Cooldown); err == nil && c > 0 {
				row.QuietUntil = r.LastFired.Add(c)
			}
		}
		v.Rules = append(v.Rules, row)
	}
	// Firing rules first, then by when they last fired.
	sort.SliceStable(v.Rules, func(i, j int) bool {
		a, b := v.Rules[i], v.Rules[j]
		if (a.State == stateFiring) != (b.State == stateFiring) {
			return a.State == stateFiring
		}
		return a.LastFired.After(b.LastFired)
	})
	for _, s := range sups {
		if s.Active {
			v.Active = append(v.Active, s)
		} else {
			v.Expired = append(v.Expired, s)
		}
	}
	sort.SliceStable(v.Active, func(i, j int) bool { return v.Active[i].Expires.Before(v.Active[j].Expires) })
	sort.SliceStable(v.Expired, func(i, j int) bool { return v.Expired[i].Expires.After(v.Expired[j].Expires) })
	if len(v.Expired) > 20 {
		v.Expired = v.Expired[:20]
	}
	return v
}

func (s *Server) alerts(r *http.Request, _ *Snapshot, _ user) any {
	rules, rerr := s.Data.Alerts(r.Context())
	sups, serr := s.Data.Suppressions(r.Context())
	if errors.Is(rerr, ErrNotConfigured) {
		return AlertsView{}
	}
	if errors.Is(rerr, ErrNoAlerting) && errors.Is(serr, ErrNoAlerting) {
		return AlertsView{Configured: true}
	}
	q := r.URL.Query()
	v := openAlert(BuildAlerts(rules, sups, s.Views, s.now()), q)
	v = FilterAlerts(v, q, s.now())
	for _, e := range []error{rerr, serr} {
		if t := errText(e); t != "" && !errors.Is(e, ErrNoAlerting) {
			v.Error = t
		}
	}
	return v
}

// openAlert finds the rule or mute named by ?open= ("rule:NAME" or
// "mute:ID") for the side panel. It looks before any filter, so a shared
// link opens the panel whatever the tab.
func openAlert(v AlertsView, q url.Values) AlertsView {
	open := q.Get("open")
	if open == "" {
		return v
	}
	v.Closed = strings.TrimSuffix("/alerts"+qset(q, "open", ""), "?")
	if name, ok := strings.CutPrefix(open, "rule:"); ok {
		for i := range v.Rules {
			if v.Rules[i].Name == name {
				r := v.Rules[i]
				v.OpenRule = &r
				return v
			}
		}
	}
	if id, ok := strings.CutPrefix(open, "mute:"); ok {
		for _, s := range append(append([]Suppression(nil), v.Active...), v.Expired...) {
			if s.ID == id {
				m := s
				v.OpenMute = &m
				return v
			}
		}
	}
	v.Missing = "Nothing on this page has that name any more. It may have been removed or expired."
	return v
}

// Source describes a data source on the sources page.
type Source struct {
	SourceInfo
	Name, Shows, Enable string
	Pages               []Link
	Warnings            []string
}

// sourceMeta is what each source feeds and how to turn it on.
var sourceMeta = map[string]struct {
	name, shows, enable string
	pages               []string
	warn                []string // snapshot warnings that start with one of these belong to the source
}{
	"config":       {"Policies and campaigns", "security profiles, agent policies, routes (GatewayPolicies), admission policies (ScanPolicies), plugins and red-team campaigns", "--config DIR (local) or --cluster", []string{pageAgents, pageRoutes, pageRedteam, pageDetectors, pagePlugins}, []string{"config", "SecurityProfiles", "AgentPolicies", "RedTeamCampaigns", "GatewayPolicies", "ScanPolicies", "CiguaPlugins"}},
	pageInventory:  {"Inventory and posture", "AI assets (AIAssets) and posture results", "--cluster, or --inventory PATH (local mode)", []string{pageInventory, pageSupply, pageAgents}, []string{"AIAssets", "PolicyReport", "ClusterPolicyReport"}},
	"scorecards":   {"Bench scorecards", "the measured F1 and false-positive rate of each detection", "--scorecards DIR", []string{pageDetectors, pageBenchmarks, pageRoutes}, []string{"scorecards"}},
	"metrics":      {"Prometheus", "counts of guard verdicts and detections, and verdicts per hour", "--prometheus URL", []string{pageOverview}, []string{"prometheus"}},
	"scanapi":      {"Guard Scan API", "approvals, the quarantine list and how the guard is deployed", "--scan-api URL with CIGUA_CONSOLE_APPROVER_KEY", []string{pageApprovals, pageQuarantines}, []string{"guard status"}},
	"store":        {"Findings store", "findings, the guard's decisions (Activity), agent timelines, alert rules and mutes (suppressions)", "--store-api URL with CIGUA_CONSOLE_QUERY_KEY", []string{collFindings, pageActivity, "tool-calls", "alerts"}, nil},
	pageIntel:      {"Threat intel", "OSV advisories for AI packages and MCP servers, including malicious packages", "cigua intel sync, then --intel DIR (default: the CLI cache)", []string{pageIntel, pageSupply}, nil},
	"trust":        {"Skill trust", "trust decisions for Agent Skills and MCP servers", "cigua skill evaluate (local), or SkillTrust resources (--cluster)", []string{pageSupply}, []string{"SkillTrust"}},
	pageCompliance: {"Compliance evidence", "OSCAL reports from cigua compliance report", "--compliance DIR", []string{pageCompliance}, nil},
	pageAudit:      {"Audit log", "the hash chain and its signed checkpoints", "--audit DIR with --audit-key FILE", []string{pageAudit}, nil},
}

// SourcesView is the data sources page.
type SourcesView struct {
	Sources    []Source
	Configured int
	Deployment DeploymentCard // how the guard is deployed
}

// BuildSources describes each source with the snapshot warnings it raised.
func BuildSources(infos []SourceInfo, warnings []string) SourcesView {
	var v SourcesView
	for _, in := range infos {
		m := sourceMeta[in.Key]
		src := Source{SourceInfo: in, Name: m.name, Shows: m.shows, Enable: m.enable}
		if src.Name == "" {
			src.Name = in.Key
		}
		for _, p := range m.pages {
			src.Pages = append(src.Pages, Link{Label: pageTitles[p], Href: pageHref(p)})
		}
		for _, w := range warnings {
			for _, p := range m.warn {
				if strings.HasPrefix(w, p) {
					src.Warnings = append(src.Warnings, w)
					break
				}
			}
		}
		if in.Configured {
			v.Configured++
		}
		v.Sources = append(v.Sources, src)
	}
	return v
}

func (s *Server) sources(_ *http.Request, snap *Snapshot, _ user) any {
	v := BuildSources(s.Data.Sources(), snap.Warnings)
	v.Deployment = BuildDeployment(*snap)
	return v
}

// Attention is one item of the overview's "needs attention" list.
type Attention struct {
	Level        string // lvlUrgent, lvlSoon or lvlNote
	Text, Detail string
	Href, Action string
	ID           string // the rule id behind the item, shown as a tag
}

// live is what the overview reads beyond the snapshot, fetched in parallel.
type live struct {
	approvals    []domain.Approval
	approvalsErr error
	quarantines  []domain.Quarantine
	qErr         error
	rules        []AlertRule
	rulesErr     error
	sups         []Suppression
	supsErr      error
}

func (s *Server) readLive(ctx context.Context) live {
	var l live
	var wg sync.WaitGroup
	wg.Add(4)
	go func() { defer wg.Done(); l.approvals, l.approvalsErr = s.Data.Approvals(ctx) }()
	go func() { defer wg.Done(); l.quarantines, l.qErr = s.Data.Quarantines(ctx) }()
	go func() { defer wg.Done(); l.rules, l.rulesErr = s.Data.Alerts(ctx) }()
	go func() { defer wg.Done(); l.sups, l.supsErr = s.Data.Suppressions(ctx) }()
	wg.Wait()
	return l
}

// BuildAttention lists what needs a person, most severe first. Each item
// links to the page where it is handled.
func BuildAttention(o Overview, snap Snapshot, l live, now time.Time) []Attention {
	var out []Attention
	add := func(level, text, detail, href, action string, id ...string) {
		a := Attention{Level: level, Text: text, Detail: detail, Href: href, Action: action}
		if len(id) > 0 {
			a.ID = id[0]
		}
		out = append(out, a)
	}
	if l.approvalsErr == nil {
		if p := BuildApprovals(l.approvals).Pending; len(p) > 0 {
			level := lvlSoon
			if p[0].ExpiresAt.Sub(now) < UrgentWithin {
				level = lvlUrgent
			}
			detail := "The next expires " + until(p[0].ExpiresAt.Sub(now)) + "."
			if !p[0].ExpiresAt.After(now) {
				detail = "The oldest expired before anyone decided, so its call will not run."
			}
			add(level, plural(len(p), "tool call waits", "tool calls wait")+" for a human decision", detail, "/approvals", "Decide")
		}
	}
	if l.qErr == nil {
		n, held := quarantineCounts(l.quarantines)
		if held {
			add(lvlUrgent, "Every agent is held", "A guard has not read the quarantine store yet, so it blocks all agent traffic until it can.", "/quarantines", "Review")
		}
		if n > 0 {
			add(lvlUrgent, plural(n, "agent is", "agents are")+" quarantined", "Every guard refuses their tool calls.", "/quarantines", "Review")
		}
	}
	// One line for agents and settings, so the list stays at nine lines:
	// unpolicied agents first, then policies and routes with a high risk.
	agents := BuildAgents(snap)
	weak := weakSettings(agents, snap)
	if n := len(agents.Unpolicied); n > 0 {
		detail := "Nothing authorizes their tool calls."
		if weak != "" {
			detail += " Also, " + weak + "."
		}
		add(lvlUrgent, plural(n, "agent has", "agents have")+" no policy", detail, "/agents", "Review agents", "CG-POS-010")
	} else if weak != "" {
		href := "/agents?risk=with+risks"
		if agents.Severe() == 0 {
			href = "/routes?risk=with+risks"
		}
		add(lvlUrgent, strings.ToUpper(weak[:1])+weak[1:], "Each setting weakens protection. The page names the fix.", href, "Review settings", "CG-POS-028")
	}
	if o.LatestPassed != nil && !*o.LatestPassed {
		detail := "The latest campaign failed its gate."
		if o.LatestRisk != nil {
			detail = "The latest campaign failed its gate with a risk of " + strconv.Itoa(*o.LatestRisk) + " out of 100."
		}
		add(lvlUrgent, "Red-team gate failed", detail, "/redteam", "Open campaigns")
	}
	high := 0
	for _, f := range snap.Findings {
		if f.Result == resultFail && (f.Severity == sevCritical || f.Severity == sevHigh) {
			high++
		}
	}
	switch {
	case high > 0:
		detail := "The inventory page names the fix for each."
		if o.FailingTotal > high {
			detail = plural(o.FailingTotal, "posture check fails", "posture checks fail") + " in all."
		}
		add(lvlUrgent, plural(high, "critical or high posture check fails", "critical or high posture checks fail"), detail, "/inventory?result=fail", "Fix posture")
	case o.FailingTotal > 0:
		add(lvlSoon, plural(o.FailingTotal, "posture check fails", "posture checks fail"), "None is critical or high.", "/inventory?result=fail", "Fix posture")
	}
	if l.rulesErr == nil {
		if v := BuildAlerts(l.rules, nil, nil, now); v.Firing > 0 {
			add(lvlSoon, plural(v.Firing, "alert rule is", "alert rules are")+" firing", "A rule fires when at least its threshold of matching records arrive within its time window.", "/alerts", "Open alerts")
		}
	}
	expired := 0
	for _, a := range snap.Assets {
		if a.Spec.Register != nil && registerRow(a, *a.Spec.Register, now).Expired {
			expired++
		}
	}
	if expired > 0 {
		add(lvlSoon, plural(expired, "AI system's approval has", "AI systems' approvals have")+" expired", "Renew approvals in the AI system register.", "/inventory#register", "Open register", "CG-POS-017")
	}
	if below := o.Coverage.Counts["below target"]; below > 0 {
		detail := "Measured quality misses the target."
		if n := o.Coverage.Counts[StatusUnmeasured]; n > 0 {
			detail += " " + plural(n, "more is", "more are") + " not measured."
		}
		add(lvlSoon, plural(below, "detection is", "detections are")+" below target", detail, "/detectors?status=below+target", "Close gaps")
	}
	if l.supsErr == nil {
		active := 0
		for _, x := range l.sups {
			if x.Active {
				active++
			}
		}
		if active > 0 {
			add(lvlNote, plural(active, "mute hides", "mutes hide")+" findings from alerts", "Blocked requests always count.", "/alerts?tab=muted", "Review")
		}
	}
	rank := map[string]int{lvlUrgent: 0, lvlSoon: 1, lvlNote: 2}
	sort.SliceStable(out, func(i, j int) bool { return rank[out[i].Level] < rank[out[j].Level] })
	return out
}

// weakSettings says how many AgentPolicies and routes have a high or
// critical risk (app.ReviewAgentPolicy, ReviewRoute, ReviewProfile), or ""
// when none has. Those risks do not depend on the catalog.
func weakSettings(agents AgentsView, snap Snapshot) string {
	routes := 0
	for _, r := range BuildRoutes(nil, snap).Routes {
		if app.MostSevere(r.AllRisks()) >= domain.SeverityHigh {
			routes++
		}
	}
	var parts []string
	if n := agents.Severe(); n > 0 {
		parts = append(parts, plural(n, "agent policy", "agent policies"))
	}
	if routes > 0 {
		parts = append(parts, plural(routes, "route", "routes"))
	}
	if len(parts) == 0 {
		return ""
	}
	verb := " has a high-severity risk"
	if len(parts) > 1 || agents.Severe() > 1 || routes > 1 {
		verb = " have a high-severity risk"
	}
	return strings.Join(parts, " and ") + verb
}

// plural formats "1 thing is" or "3 things are".
func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// isNotConfigured reports whether err says the source is not configured.
func isNotConfigured(err error) bool { return errors.Is(err, ErrNotConfigured) }
