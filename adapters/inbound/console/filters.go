package console

import (
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/domain"
)

// Filters for the pages built from cluster or config state that list a
// handful to a few hundred rows (routes, plugins, agents, campaigns,
// quarantines, approvals, alerts, supply chain). They run in the page
// handler, after the builder the JSON API shares, so the API stays
// unfiltered and the page and its download always agree.

// FilterSelect is one field of a filter bar's "+ Filter" menu. Counted is
// true when each option's Count is how many rows have it.
type FilterSelect struct {
	Key, Label string
	Options    []Option
	Counted    bool
	Verbatim   bool // labels are names (agents, tools): shown as they are, not in sentence case
}

// FilterBar is the filter bar of a list page (ADR-0052): default views, a
// search box, a "+ Filter" menu whose fields take several values and "is
// not", the active filters as chips, a time range where rows have a time,
// and how many rows match. Its whole state is in the URL.
type FilterBar struct {
	Path        string // the page, for "Clear all"
	Label       string // what is filtered, for the form's accessible name
	Placeholder string
	Noun        string // what a row is, plural ("rules"), for the count
	NounOne     string // the same, for one row ("rule"); defaults to Noun
	Query       url.Values
	Selects     []FilterSelect
	Chips       []Chip
	Views       []Link   // default views, shown as tabs
	Ranges      []Link   // time range presets, when rows have a time
	Extra       []string // more URL keys the page filters on, kept by its forms
	Shown       int
	Total       int
}

// Active reports whether any filter is set.
func (f FilterBar) Active() bool { return len(f.Chips) > 0 }

// Count is the bar's count line: "3 calls in all", or "1 of 3 calls in
// all" when a filter is set. The noun agrees with the total.
func (f FilterBar) Count() string {
	n := strconv.Itoa(f.Total)
	if f.Active() {
		n = strconv.Itoa(f.Shown) + " of " + n
	}
	noun := f.Noun
	if f.Total == 1 && f.NounOne != "" {
		noun = f.NounOne
	}
	return strings.TrimSpace(n + " " + noun)
}

// Keep lists the URL keys the bar's forms carry from one submit to the
// next: the search, each field and its "is not", the sort and the views'
// own keys.
func (f FilterBar) Keep() []string {
	keys := []string{"q"}
	for _, s := range f.Selects {
		keys = append(keys, s.Key, "op."+s.Key)
	}
	return append(keys, append([]string{"sort", "dir", "watch", fieldSince}, f.Extra...)...)
}

func newFilterBar(path, label, placeholder string, q url.Values, selects ...FilterSelect) FilterBar {
	keys := []string{"q"}
	for _, s := range selects {
		keys = append(keys, s.Key)
	}
	return FilterBar{Path: path, Label: label, Placeholder: placeholder, Query: q, Selects: selects, Chips: chips(q, keys...)}
}

// matchAny reports whether ?key= is unset or matches one of values (or,
// negated, none of them).
func matchAny(q url.Values, key string, values []string) bool {
	set, neg := filterSet(q, key)
	if len(set) == 0 {
		return true
	}
	hit := false
	for _, v := range values {
		hit = hit || inFold(set, v)
	}
	return hit != neg
}

// Query keys and table names used in several places.
const (
	keySeverity    = "severity"
	keyDefault     = "default"
	keyTrust       = "trust"
	keyFrom        = "from"
	keyView        = "view"
	tblQuarantines = "quarantines"
	keyRisk        = "risk"
	keyState       = "state"
	keyResult      = "result"
)

// Values of the state filters.
const (
	riskWith       = "with risks"
	riskNone       = "none"
	stateReady     = "ready"
	stateNotReady  = "not ready"
	stateUnverif   = "unverified"
	stateNotPinned = "not pinned"
	gatePassed     = "passed"
	gateFailed     = "failed"
	gateNotRun     = "not run"
)

// routeProtocols is a route's protocols; LLM_CHAT when none are set.
func routeProtocols(gp *v1alpha1.GatewayPolicy) []string {
	if len(gp.Spec.Protocols) == 0 {
		return []string{string(domain.ProtocolLLMChat)}
	}
	return gp.Spec.Protocols
}

// FilterRoutes filters routes by ?q= ?protocol= ?risk=.
func FilterRoutes(v RoutesView, q url.Values) RoutesView {
	v.Filters = newFilterBar("/routes", "routes", "route, HTTPRoute, profile, risk", q,
		FilterSelect{Key: "protocol", Label: "Protocol", Options: options(q, "protocol", string(domain.ProtocolLLMChat), string(domain.ProtocolMCP), string(domain.ProtocolA2A))},
		FilterSelect{Key: keyRisk, Label: "Risks", Options: options(q, keyRisk, riskWith, riskNone)})
	v.Filters.Noun, v.Filters.NounOne = "routes", "route"
	v.Filters.Total = len(v.Routes)
	var out []Route
	for _, r := range v.Routes {
		risk := riskNone
		if len(r.AllRisks()) > 0 {
			risk = riskWith
		}
		p := r.Policy
		if matchAny(q, "protocol", routeProtocols(p)) && match(q, keyRisk, risk) &&
			contains(q.Get("q"), p.Name, p.Spec.TargetRef, p.Spec.Profile, strings.Join(r.RiskMessages(), " ")) {
			out = append(out, r)
		}
	}
	v.Routes, v.Filters.Shown = out, len(out)
	return v
}

// pluginStates are the state filter values a plugin matches.
func pluginStates(r PluginRow) []string {
	var s []string
	if r.Plugin.Status.Ready {
		s = append(s, stateReady)
	} else {
		s = append(s, stateNotReady)
	}
	if !r.Plugin.Status.Verified {
		s = append(s, stateUnverif)
	}
	if !r.Pinned {
		s = append(s, stateNotPinned)
	}
	return s
}

// FilterPlugins filters plugins by ?q= ?kind= ?state=.
func FilterPlugins(v PluginsView, q url.Values) PluginsView {
	var kinds []string
	for _, r := range v.Plugins {
		kinds = append(kinds, r.Plugin.Spec.Kind)
	}
	v.Filters = newFilterBar("/plugins", "plugins", "name, image, detection id", q,
		FilterSelect{Key: "kind", Label: "Kind", Options: options(q, "kind", kinds...)},
		FilterSelect{Key: keyState, Label: "State", Options: options(q, keyState, stateReady, stateNotReady, stateUnverif, stateNotPinned)})
	v.Filters.Noun, v.Filters.NounOne = "plugins", "plugin"
	v.Filters.Total = len(v.Plugins)
	var out []PluginRow
	for _, r := range v.Plugins {
		p := r.Plugin
		if match(q, "kind", p.Spec.Kind) && matchAny(q, keyState, pluginStates(r)) &&
			contains(q.Get("q"), p.Name, p.Namespace, p.Spec.Image, p.Spec.Endpoint, strings.Join(r.IDs, " ")) {
			out = append(out, r)
		}
	}
	v.Plugins, v.Filters.Shown = out, len(out)
	return v
}

// defaultAction is a policy's default action, block when unset.
func defaultAction(s string) string {
	if s == "" {
		return "block"
	}
	return s
}

// FilterAgents filters AgentPolicies by ?q= (policy, agent ids, profile,
// tools, risks), ?default= and ?risk=.
func FilterAgents(v AgentsView, q url.Values) AgentsView {
	var defs []string
	for _, p := range v.Policies {
		defs = append(defs, defaultAction(p.Spec.DefaultAction))
	}
	v.Filters = newFilterBar("/agents", "agent policies", "policy, agent id, profile, tool, risk", q,
		FilterSelect{Key: keyDefault, Label: "Default action", Options: options(q, keyDefault, defs...)},
		FilterSelect{Key: keyRisk, Label: "Risks", Options: options(q, keyRisk, riskWith, riskNone)})
	v.Filters.Noun, v.Filters.NounOne = "agent policies", "agent policy"
	v.Filters.Total = len(v.Policies)
	var out []*v1alpha1.AgentPolicy
	for _, p := range v.Policies {
		var tools []string
		for _, rs := range [][]v1alpha1.ToolRule{p.Spec.Allow, p.Spec.RequireApproval, p.Spec.Deny} {
			for _, r := range rs {
				tools = append(tools, rule(r))
			}
		}
		rs, risk := v.RisksOf(p), riskNone
		if len(rs) > 0 {
			risk = riskWith
		}
		if match(q, keyDefault, defaultAction(p.Spec.DefaultAction)) && match(q, keyRisk, risk) &&
			contains(q.Get("q"), p.Name, strings.Join(p.Spec.Agents, " "), p.Spec.Profile, strings.Join(tools, " "), strings.Join(riskMessages(rs), " ")) {
			out = append(out, p)
		}
	}
	v.Policies, v.Filters.Shown = out, len(out)
	return v
}

// rule is a tool rule as server/tool.
func rule(r v1alpha1.ToolRule) string {
	return r.Server + "/" + r.Tool
}

// CampaignsView is the red-team page.
type CampaignsView struct {
	Campaigns []CampaignDetail
	Filters   FilterBar
}

// gateOf is a campaign's gate state.
func gateOf(c CampaignDetail) string {
	switch p := c.Campaign.Status.Passed; {
	case p == nil:
		return gateNotRun
	case *p:
		return gatePassed
	}
	return gateFailed
}

// FilterCampaigns filters campaigns by ?q= ?gate=.
func FilterCampaigns(cs []CampaignDetail, q url.Values) CampaignsView {
	v := CampaignsView{Filters: newFilterBar("/redteam", "campaigns", "name, target, suite", q,
		FilterSelect{Key: "gate", Label: "Gate", Options: options(q, "gate", gatePassed, gateFailed, gateNotRun)})}
	v.Filters.Noun, v.Filters.NounOne = "campaigns", "campaign"
	v.Filters.Total = len(cs)
	for _, c := range cs {
		s := c.Campaign.Spec
		if match(q, "gate", gateOf(c)) && contains(q.Get("q"), c.Campaign.Name, c.Target(), s.Model, s.Profile, strings.Join(s.Suites, " ")) {
			v.Campaigns = append(v.Campaigns, c)
		}
	}
	v.Filters.Shown = len(v.Campaigns)
	return v
}

// QuarantinesView is the quarantines and grants page.
type QuarantinesView struct {
	Quarantines             []domain.Quarantine
	QConfigured             bool
	QError                  string
	Grants                  []Grant
	GConfigured             bool
	GError                  string
	Filters                 FilterBar
	QuarantineTotal, GrantN int
	// Hold is the cold-start hold when a guard lists it (every agent is
	// blocked until it has read the quarantine store); it is kept whatever
	// the filter says.
	Hold *domain.Quarantine
}

// FilterQuarantines filters both lists by ?q= (agent, reason, tools, who).
func FilterQuarantines(v QuarantinesView, q url.Values) QuarantinesView {
	v.Filters = newFilterBar("/quarantines", "quarantines and grants", "agent, reason, tool, who", q)
	v.QuarantineTotal, v.GrantN = len(v.Quarantines), len(v.Grants)
	for i := range v.Quarantines {
		if v.Quarantines[i].HoldsAll() {
			v.Hold = &v.Quarantines[i]
		}
	}
	v.Filters.Noun, v.Filters.NounOne = "quarantines and grants", "quarantine or grant"
	v.Filters.Total = len(v.Quarantines) + len(v.Grants)
	needle := q.Get("q")
	qs := v.Quarantines[:0:0]
	for _, x := range v.Quarantines {
		if contains(needle, x.Agent, x.Reason, x.By, x.Source) {
			qs = append(qs, x)
		}
	}
	gs := v.Grants[:0:0]
	for _, g := range v.Grants {
		if contains(needle, g.Agent, g.Name, g.Session, g.GrantedBy, strings.Join(g.Tools, " ")) {
			gs = append(gs, g)
		}
	}
	v.Quarantines, v.Grants = qs, gs
	v.Filters.Shown = len(qs) + len(gs)
	return v
}

// Tabs of the alerts page, and its filter keys.
const (
	keyTab    = "tab"
	tabFiring = stateFiring
	tabMuted  = "muted"
	tabRules  = "rules"
	keyBy     = "by"
	keySource = "source"
	within24h = "24h"
)

// FilterAlerts picks the alerts page's tab and applies its filters. Firing
// and All rules filter rules by severity, source and (All rules) state;
// Muted filters active mutes by source, who muted and expiry. With no tab,
// the page opens on Firing when a rule fires, else on All rules.
func FilterAlerts(v AlertsView, q url.Values, now time.Time) AlertsView {
	v.RulesTotal, v.MutedTotal = len(v.Rules), len(v.Active)
	tab := q.Get(keyTab)
	if tab != tabFiring && tab != tabMuted && tab != tabRules {
		tab = tabRules
		if v.Firing > 0 && q.Get(keyState) == "" {
			tab = tabFiring
		}
	}
	v.Tab = tab
	needle := q.Get("q")
	if tab == tabMuted {
		var srcs, by []string
		for _, s := range v.Active {
			srcs, by = append(srcs, s.Collection), append(by, s.By)
		}
		sel, _ := filterSet(q, keyExpires)
		expires := []Option{{Value: "", Label: "All", Selected: len(sel) == 0},
			{Value: within24h, Label: "Within 24 hours", Selected: inFold(sel, within24h)}}
		v.Filters = newFilterBar("/alerts", "mutes", "Search what is muted, why or by whom", q,
			FilterSelect{Key: keySource, Label: filterLabels[keySource], Options: options(q, keySource, srcs...), Counted: true},
			FilterSelect{Key: keyBy, Label: "Muted by", Options: options(q, keyBy, by...), Counted: true, Verbatim: true},
			FilterSelect{Key: keyExpires, Label: "Expires", Options: expires})
		v.Filters.Noun, v.Filters.NounOne = "mutes", "mute"
		keep := func(s Suppression) bool {
			return matchAny(q, keySource, []string{s.Collection}) && matchAny(q, keyBy, []string{s.By}) &&
				contains(needle, s.ID, s.Query, s.Reason, s.By)
		}
		soon := func(s Suppression) bool { return s.Expires.Sub(now) <= 24*time.Hour }
		active := v.Active[:0:0]
		for _, s := range v.Active {
			if keep(s) && (len(sel) == 0 || soon(s)) {
				active = append(active, s)
			}
		}
		expired := v.Expired[:0:0]
		for _, s := range v.Expired {
			if keep(s) {
				expired = append(expired, s)
			}
		}
		v.Filters.Total, v.Filters.Shown = len(v.Active), len(active)
		v.Rules, v.Active, v.Expired = nil, active, expired
	} else {
		rows := v.Rules[:0:0]
		for _, r := range v.Rules {
			if tab == tabRules || r.State == stateFiring {
				rows = append(rows, r)
			}
		}
		var sevs, srcs, states []string
		for _, r := range rows {
			sevs, srcs, states = append(sevs, sevKey(r.Severity)), append(srcs, r.Source), append(states, r.State)
		}
		sort.SliceStable(sevs, func(i, j int) bool { return sevRank[sevs[i]] > sevRank[sevs[j]] })
		selects := []FilterSelect{
			{Key: keySeverity, Label: filterLabels[keySeverity], Options: options(q, keySeverity, slices.DeleteFunc(sevs, func(s string) bool { return s == "none" })...), Counted: true},
			{Key: keySource, Label: filterLabels[keySource], Options: options(q, keySource, srcs...), Counted: true}}
		if tab == tabRules {
			st := options(q, keyState, states...)
			for i := range st {
				if st[i].Value != "" {
					st[i].Label = statusLabel(st[i].Value)
				}
			}
			selects = append(selects, FilterSelect{Key: keyState, Label: "State", Options: st, Counted: true})
		}
		v.Filters = newFilterBar("/alerts", "alert rules", "Search rules, queries or channels", q, selects...)
		v.Filters.Noun, v.Filters.NounOne = "rules", "rule"
		shown := rows[:0:0]
		for _, r := range rows {
			if matchAny(q, keySeverity, []string{sevKey(r.Severity)}) && matchAny(q, keySource, []string{r.Source}) &&
				(tab != tabRules || matchAny(q, keyState, []string{r.State})) &&
				contains(needle, r.Name, r.View, r.Query, strings.Join(r.Channels, " ")) {
				shown = append(shown, r)
			}
		}
		v.Filters.Total, v.Filters.Shown = len(rows), len(shown)
		v.Rules, v.Active, v.Expired = shown, nil, nil
	}
	for i, c := range v.Filters.Chips {
		switch c.Key {
		case keyExpires:
			v.Filters.Chips[i].Value = "within 24 hours"
		case keyState:
			v.Filters.Chips[i].Value = strings.ToLower(statusLabel(c.Value))
		}
	}
	v.Filters.Extra = []string{keyTab}
	tabLink := func(name, label string, n int) Link {
		return Link{Label: label, Href: "/alerts?tab=" + name, Current: tab == name, Count: n}
	}
	v.Filters.Views = []Link{tabLink(tabFiring, "Firing", v.Firing), tabLink(tabMuted, "Muted", v.MutedTotal), tabLink(tabRules, "All rules", v.RulesTotal)}
	return v
}

// FilterSupply filters trust decisions by ?trust= and every list by ?q=.
func FilterSupply(v SupplyView, q url.Values) SupplyView {
	var states []string
	for _, t := range v.Trust {
		states = append(states, string(t.State))
	}
	v.Filters = newFilterBar("/supply-chain", "supply chain", "name, digest, image, rule", q,
		FilterSelect{Key: keyTrust, Label: "Trust state", Options: options(q, keyTrust, states...)})
	v.Filters.Noun, v.Filters.NounOne = "items", "item"
	v.Filters.Total = len(v.Trust) + len(v.Artifacts) + len(v.Malicious) + len(v.Policies) + len(v.AdmissionRows)
	needle := q.Get("q")
	trust := v.Trust[:0:0]
	for _, t := range v.Trust {
		if match(q, keyTrust, string(t.State)) && contains(needle, t.Name, t.Digest, t.Reason, t.Actor) {
			trust = append(trust, t)
		}
	}
	v.Trust = trust
	asset := func(xs []v1alpha1.AIAsset) []v1alpha1.AIAsset {
		out := xs[:0:0]
		for _, a := range xs {
			if contains(needle, a.Spec.Kind, a.Spec.Name, a.Spec.Location, a.Spec.Digest, a.Namespace) {
				out = append(out, a)
			}
		}
		return out
	}
	v.Artifacts, v.Malicious = asset(v.Artifacts), asset(v.Malicious)
	pols := v.Policies[:0:0]
	for _, p := range v.Policies {
		if contains(needle, p.Name, strings.Join(p.Spec.ImageReferences, " "), strings.Join(p.Spec.RequiredAttestations, " ")) {
			pols = append(pols, p)
		}
	}
	v.Policies = pols
	rows := v.AdmissionRows[:0:0]
	for _, r := range v.AdmissionRows {
		if contains(needle, r.Policy, r.Rule, r.Resource, r.Message) {
			rows = append(rows, r)
		}
	}
	v.AdmissionRows = rows
	v.Filters.Shown = len(v.Trust) + len(v.Artifacts) + len(v.Malicious) + len(v.Policies) + len(v.AdmissionRows)
	return v
}
