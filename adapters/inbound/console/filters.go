package console

import (
	"net/url"
	"strings"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/domain"
)

// Filters for the pages built from cluster or config state that list a
// handful to a few hundred rows (routes, plugins, agents, campaigns,
// quarantines, approvals, alerts, supply chain). They run in the page
// handler, after the builder the JSON API shares, so the API stays
// unfiltered and the page and its download always agree.

// FilterSelect is one select of a filter bar.
type FilterSelect struct {
	Key, Label string
	Options    []Option
}

// FilterBar is the filter form of a page: a search box, selects, the
// active filters as chips and how many rows match.
type FilterBar struct {
	Path        string // the page, for "Clear all"
	Label       string // what is filtered, for the form's accessible name
	Placeholder string
	Query       url.Values
	Selects     []FilterSelect
	Chips       []Chip
	Shown       int
	Total       int
}

// Active reports whether any filter is set.
func (f FilterBar) Active() bool { return len(f.Chips) > 0 }

func newFilterBar(path, label, placeholder string, q url.Values, selects ...FilterSelect) FilterBar {
	keys := []string{"q"}
	for _, s := range selects {
		keys = append(keys, s.Key)
	}
	return FilterBar{Path: path, Label: label, Placeholder: placeholder, Query: q, Selects: selects, Chips: chips(q, keys...)}
}

// matchAny reports whether ?key= is empty or equals one of values.
func matchAny(q url.Values, key string, values []string) bool {
	if q.Get(key) == "" {
		return true
	}
	for _, v := range values {
		if match(q, key, v) {
			return true
		}
	}
	return false
}

// Query keys and table names used in several places.
const (
	keySeverity    = "severity"
	keyDefault     = "default"
	keyTrust       = "trust"
	tblQuarantines = "quarantines"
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
		FilterSelect{"protocol", "Protocol", options(q, "protocol", string(domain.ProtocolLLMChat), string(domain.ProtocolMCP), string(domain.ProtocolA2A))},
		FilterSelect{"risk", "Risks", options(q, "risk", riskWith, riskNone)})
	v.Filters.Total = len(v.Routes)
	var out []Route
	for _, r := range v.Routes {
		risk := riskNone
		if len(r.AllRisks()) > 0 {
			risk = riskWith
		}
		p := r.Policy
		if matchAny(q, "protocol", routeProtocols(p)) && match(q, "risk", risk) &&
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
		FilterSelect{"kind", "Kind", options(q, "kind", kinds...)},
		FilterSelect{"state", "State", options(q, "state", stateReady, stateNotReady, stateUnverif, stateNotPinned)})
	v.Filters.Total = len(v.Plugins)
	var out []PluginRow
	for _, r := range v.Plugins {
		p := r.Plugin
		if match(q, "kind", p.Spec.Kind) && matchAny(q, "state", pluginStates(r)) &&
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
		FilterSelect{keyDefault, "Default action", options(q, keyDefault, defs...)},
		FilterSelect{"risk", "Risks", options(q, "risk", riskWith, riskNone)})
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
		if match(q, keyDefault, defaultAction(p.Spec.DefaultAction)) && match(q, "risk", risk) &&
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
		FilterSelect{"gate", "Gate", options(q, "gate", gatePassed, gateFailed, gateNotRun)})}
	v.Filters.Total = len(cs)
	for _, c := range cs {
		s := c.Campaign.Spec
		if match(q, "gate", gateOf(c)) && contains(q.Get("q"), c.Campaign.Name, s.TargetLabel(), s.Model, s.Profile, strings.Join(s.Suites, " ")) {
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
}

// FilterQuarantines filters both lists by ?q= (agent, reason, tools, who).
func FilterQuarantines(v QuarantinesView, q url.Values) QuarantinesView {
	v.Filters = newFilterBar("/quarantines", "quarantines and grants", "agent, reason, tool, who", q)
	v.QuarantineTotal, v.GrantN = len(v.Quarantines), len(v.Grants)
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

// FilterApprovals filters both lists by ?q= (agent, server, tool, reason,
// approver) and decided ones by ?status=.
func FilterApprovals(v ApprovalsView, q url.Values) ApprovalsView {
	var sts []string
	for _, a := range v.Decided {
		sts = append(sts, string(a.Status))
	}
	v.Filters = newFilterBar("/approvals", "approvals", "agent, server, tool, approver", q,
		FilterSelect{"status", "Decision", options(q, "status", sts...)})
	v.Filters.Total = len(v.Pending) + len(v.Decided)
	keep := func(a domain.Approval) bool {
		return contains(q.Get("q"), a.Agent, a.Server, a.Tool, a.Reason, a.Approver, a.ID)
	}
	pend := v.Pending[:0:0]
	if q.Get("status") == "" {
		for _, a := range v.Pending {
			if keep(a) {
				pend = append(pend, a)
			}
		}
	}
	dec := v.Decided[:0:0]
	for _, a := range v.Decided {
		if match(q, "status", string(a.Status)) && keep(a) {
			dec = append(dec, a)
		}
	}
	v.Pending, v.Decided = pend, dec
	v.Filters.Shown = len(pend) + len(dec)
	return v
}

// FilterAlerts filters rules by ?q= ?state= and suppressions by ?q=.
func FilterAlerts(v AlertsView, q url.Values) AlertsView {
	v.Filters = newFilterBar("/alerts", "alert rules and suppressions", "rule, view, query, reason", q,
		FilterSelect{"state", "Rule state", options(q, "state", stateFiring, "quiet", "never")})
	v.Filters.Total = len(v.Rules) + len(v.Active) + len(v.Expired)
	needle := q.Get("q")
	rules := v.Rules[:0:0]
	for _, r := range v.Rules {
		if match(q, "state", r.State) && contains(needle, r.Name, r.View, r.Query, r.Severity, strings.Join(r.Channels, " ")) {
			rules = append(rules, r)
		}
	}
	sup := func(xs []Suppression) []Suppression {
		out := xs[:0:0]
		if q.Get("state") != "" {
			return out // the state filter is about rules
		}
		for _, s := range xs {
			if contains(needle, s.ID, s.Collection, s.Query, s.Reason, s.By) {
				out = append(out, s)
			}
		}
		return out
	}
	v.Rules, v.Active, v.Expired = rules, sup(v.Active), sup(v.Expired)
	v.Filters.Shown = len(v.Rules) + len(v.Active) + len(v.Expired)
	return v
}

// FilterSupply filters trust decisions by ?trust= and every list by ?q=.
func FilterSupply(v SupplyView, q url.Values) SupplyView {
	var states []string
	for _, t := range v.Trust {
		states = append(states, string(t.State))
	}
	v.Filters = newFilterBar("/supply-chain", "supply chain", "name, digest, image, rule", q,
		FilterSelect{keyTrust, "Trust state", options(q, keyTrust, states...)})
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
