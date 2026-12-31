package console

import (
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// Protect pages: routes (per-route coverage), plugins, benchmarks, supply
// chain, threat intel, the attack library and asset detail. Each reads data
// the backend already keeps; none adds an action.

// RouteCoverage is one detection id on a route: whether the route's profile
// runs it and how well it is measured.
type RouteCoverage struct {
	CoverageRow
	Enabled           bool
	Action, Threshold string
	// ServedBy is what runs the id: "guard" (deterministic or built-in),
	// the ready plugin(s) that report it, or "" when nothing deployed does.
	ServedBy string
	Deployed bool // false when its measured detector is a plugin that is not ready
}

// Route is a GatewayPolicy with its profile and coverage.
type Route struct {
	Policy         *v1alpha1.GatewayPolicy
	Profile        *v1alpha1.SecurityProfile // nil when not found
	ProfileMissing bool
	Counts         map[string]int       // coverage status of enabled ids, plus "disabled" and "not deployed"
	Risks          []app.ProtectionRisk // the route's settings that weaken it (app.ReviewRoute)
	ProfileRisks   []app.ProtectionRisk // its profile's (app.ReviewProfile; the built-in default when none is named)
	PluginsKnown   bool                 // CiguaPlugins are listed, so deployment was checked
	OutOfScope     int                  // runtime ids skipped: none of their directions is carried by the route's protocols
	Runs           GuardProfile         // the profile the guard runs for this route
	RunsDefault    bool                 // it is the guard's default profile
}

// AllRisks are the route's and its profile's risks, most severe first.
func (r Route) AllRisks() []app.ProtectionRisk {
	all := append(slices.Clone(r.Risks), r.ProfileRisks...)
	sort.SliceStable(all, func(i, j int) bool { return all[i].Severity > all[j].Severity })
	return all
}

// RiskMessages are AllRisks as text, for search, downloads and the JSON API.
func (r Route) RiskMessages() []string { return riskMessages(r.AllRisks()) }

// Urgent is true when a risk is medium or worse: the page shows them as an
// alert, and only low ones as a plain card.
func (r Route) Urgent() bool { return urgent(r.AllRisks()) }

func urgent(rs []app.ProtectionRisk) bool { return app.MostSevere(rs) >= domain.SeverityMedium }

func riskMessages(rs []app.ProtectionRisk) []string {
	out := make([]string, 0, len(rs))
	for _, x := range rs {
		out = append(out, x.Message)
	}
	return out
}

// reviewProfile reviews a SecurityProfile with the detectors that run, as
// `cigua coverage` and the operator review it (app.ReviewProfileWith); nil
// is the built-in default profile. A profile that does not convert is one
// risk.
func reviewProfile(cat *domain.Catalog, snap Snapshot, p *v1alpha1.SecurityProfile) []app.ProtectionRisk {
	dp := domain.DefaultProfile()
	if p != nil {
		var err error
		if dp, err = p.ToDomain(); err != nil {
			return []app.ProtectionRisk{app.UnloadableRisk(err)}
		}
	}
	var sources []app.CoverageSource
	if cat != nil {
		sources = coverageInput(cat, snap, nil).Sources
	}
	return app.ReviewProfileWith(cat, dp, sources)
}

// reviewAgent reviews an AgentPolicy (app.ReviewAgentPolicy). A policy that
// does not convert is one risk: the guard refuses it.
func reviewAgent(p *v1alpha1.AgentPolicy) []app.ProtectionRisk {
	dp, err := p.ToDomain()
	if err != nil {
		return []app.ProtectionRisk{app.UnloadableRisk(err)}
	}
	return app.ReviewAgentPolicy(dp)
}

// RoutesView is the routes page.
type RoutesView struct {
	Routes  []Route
	Filters FilterBar
}

// RouteDetail is one route's page.
type RouteDetail struct {
	Route
	Rows []RouteCoverage
}

// Heading is the page title: the route's target.
func (d RouteDetail) Heading() string { return d.Policy.Name }

// ProfileRating is a profile's runtime ids rated for the directions a set
// of protocols carries.
type ProfileRating struct {
	Rows         []RouteCoverage
	Counts       map[string]int // coverage status of enabled ids, plus "disabled" and "not deployed"
	OutOfScope   int            // runtime ids none of whose directions is carried
	PluginsKnown bool           // CiguaPlugins are listed, so deployment was checked
	// Unserved are the ids the profile names itself that count as "not deployed".
	Unserved []domain.DetectionID
}

// rateProfile rates each catalog runtime id under profile (nil: the
// built-in default, or a profile the console does not hold): rated as cov rates it, on only the detector the
// profile picks for an id (`detector: auto`, as the guard counts it) and
// only the detectors it lets decide (spec.detectors.source), unless the
// profile disables it or its plugin is not deployed. A plugin the profile
// refuses serves nothing. Routes and agent policies share it.
func rateProfile(cov Coverage, snap Snapshot, profile *v1alpha1.SecurityProfile, protocols []string) ProfileRating {
	pr := ProfileRating{Counts: map[string]int{}, PluginsKnown: len(snap.Plugins) > 0}
	rules := map[string]v1alpha1.DetectionRule{}
	def := snap.DefaultProfile()
	rating := ratedWith(def.Profile)
	if profile != nil {
		for _, r := range profile.Spec.Detections {
			rules[r.ID] = r
		}
		// cov has the default profile's picks and source: another profile
		// has its own.
		if profile != def.Profile {
			// cov is unrated when the default profile is not held.
			if p := ratedWith(profile); p != nil || rating != nil || def.NotHeld {
				rating = p
				if cov.cat != nil {
					cov = buildCoverage(cov.cat, snap, p)
				}
			}
		}
	}
	served := servedBy(snap.Plugins, decides(cov.cat, snap, rating))
	carried := protocolDirections(protocols)
	for _, row := range cov.Rows {
		if !runtimeCategory(row.Category) {
			continue // posture and artifact-scan ids never run on traffic
		}
		if !carriesAny(carried, row.Directions) {
			pr.OutOfScope++ // e.g. a response check on an MCP-only route
			continue
		}
		rc := RouteCoverage{CoverageRow: row, Enabled: true, Deployed: true}
		if r, ok := rules[row.ID]; ok {
			rc.Enabled = r.Enabled == nil || *r.Enabled
			rc.Action, rc.Threshold = r.Action, r.Threshold
		}
		rc.ServedBy, rc.Deployed = deployment(row, served, pr.PluginsKnown)
		switch {
		case !rc.Enabled:
			pr.Counts["disabled"]++
		case !rc.Deployed:
			pr.Counts["not deployed"]++
			if _, named := rules[row.ID]; named {
				pr.Unserved = append(pr.Unserved, domain.DetectionID(row.ID))
			}
		default:
			pr.Counts[row.Status]++
		}
		pr.Rows = append(pr.Rows, rc)
	}
	// Disabled, then not deployed, then weakest first.
	rank := map[string]int{"below target": 1, "not measured": 2, "meets target": 3, "deterministic": 4}
	sort.SliceStable(pr.Rows, func(i, j int) bool {
		a, b := pr.Rows[i], pr.Rows[j]
		if a.Enabled != b.Enabled {
			return !a.Enabled
		}
		if a.Deployed != b.Deployed {
			return !a.Deployed
		}
		return rank[a.Status] < rank[b.Status]
	})
	return pr
}

// buildRoute rates a route and reviews its settings and its profile's
// (app.ReviewRoute, app.ReviewProfile): the console has no risk rules of
// its own.
func buildRoute(cov Coverage, snap Snapshot, gp *v1alpha1.GatewayPolicy) RouteDetail {
	run := routeProfile(snap, gp.Spec.Profile)
	d := RouteDetail{Route: Route{Policy: gp, Profile: run.Profile, ProfileMissing: run.NotHeld, Runs: run,
		RunsDefault: runsDefault(snap, gp.Spec.Profile)}}
	pr := rateProfile(cov, snap, d.Profile, gp.Spec.Protocols)
	d.Rows, d.Counts, d.OutOfScope, d.PluginsKnown = pr.Rows, pr.Counts, pr.OutOfScope, pr.PluginsKnown
	route := gp.ToDomain()
	if run.NotHeld {
		route.Profile = run.Name // the guard's default, when the route names none
	}
	d.Risks = app.ReviewRoute(route, app.RouteFacts{ProfileLoaded: !d.ProfileMissing,
		NotDeployed: d.Counts["not deployed"] - len(pr.Unserved), Disabled: d.Counts["disabled"], Unserved: pr.Unserved})
	if !run.NotHeld {
		d.ProfileRisks = reviewProfile(cov.cat, snap, d.Profile)
	}
	return d
}

// runtimeCategory reports whether ids of a category are checked on live
// traffic. Posture rules run over the inventory and supply-chain ids over
// artifacts (Inventory, Supply chain), so they are not route coverage.
func runtimeCategory(c string) bool { return c != "posture" && c != "supply_chain" }

// servedBy maps each detection id, and each plugin name, to the ready
// plugins that serve it: those that decide (nil: every one).
func servedBy(plugins []*v1alpha1.CiguaPlugin, decide func(name string) bool) map[string][]string {
	out := map[string][]string{}
	for _, p := range plugins {
		if !p.Status.Ready || decide != nil && !decide(p.Name) {
			continue
		}
		out["plugin:"+p.Name] = append(out["plugin:"+p.Name], p.Name)
		for _, id := range p.Status.DetectionIDs {
			if !slices.Contains(out[id], p.Name) {
				out[id] = append(out[id], p.Name)
			}
		}
	}
	return out
}

// decides returns whether the profile rating lets the plugin called name
// decide (nil: rating lets every detector decide, or there is no catalog to
// rate with, so no row to serve). Under
// spec.detectors.source: admitted only a detector of the coverage input that
// app.Refusal does not refuse decides, as the guard and `cigua coverage`
// count it; a plugin the input does not know is not one the guard runs.
func decides(cat *domain.Catalog, snap Snapshot, rating *domain.Profile) func(string) bool {
	if rating == nil || !rating.AdmittedOnly() || cat == nil {
		return nil
	}
	in := coverageInput(cat, snap, rating)
	return func(name string) bool {
		return slices.ContainsFunc(in.Sources, func(s app.CoverageSource) bool { return s.Name == name && app.Refusal(in.Profile, s) == "" })
	}
}

// detectorName drops the version coverage rows carry ("ml-detectors@0.5.0").
func detectorName(d string) string {
	name, _, _ := strings.Cut(d, "@")
	return name
}

// builtinDetector reports whether a scorecard's detector runs inside the
// guard (cigua-guard, cigua-exfil, cigua-packages, ...), not as a plugin.
func builtinDetector(name string) bool { return strings.HasPrefix(name, "cigua-") }

// deployment says what runs a row's id. A deterministic control or a
// built-in detector runs in the guard. Otherwise a ready plugin must report
// the id or carry the scorecard's detector name. Without a plugin list the
// deployment is not checked and the row counts as deployed. A row the
// profile refuses is run by nothing, whatever is deployed: the profile,
// not the deployment, is what leaves it unchecked.
func deployment(row CoverageRow, served map[string][]string, known bool) (string, bool) {
	if row.Refused {
		return "", true
	}
	if ps := served[row.ID]; len(ps) > 0 {
		return strings.Join(ps, ", "), true
	}
	switch {
	case row.Status == "deterministic" || builtinDetector(row.Detector):
		return "guard", true
	case row.Detector == "":
		return "", true // not measured: nothing to deploy yet
	case len(served["plugin:"+detectorName(row.Detector)]) > 0:
		return detectorName(row.Detector), true
	case !known:
		return "", true
	}
	return "", false
}

// protocolDirections is the set of directions a route's protocols carry.
// LLM_CHAT (the default) carries all four: function calling puts tool calls
// and results in chat traffic. MCP carries tool calls and results; A2A carries
// messages between agents, inspected as prompts and responses.
func protocolDirections(protocols []string) map[string]bool {
	if len(protocols) == 0 {
		protocols = []string{string(domain.ProtocolLLMChat)}
	}
	by := map[domain.Protocol][]domain.Direction{
		domain.ProtocolLLMChat: {domain.DirectionPrompt, domain.DirectionResponse, domain.DirectionToolCall, domain.DirectionToolResult},
		domain.ProtocolMCP:     {domain.DirectionToolCall, domain.DirectionToolResult},
		domain.ProtocolA2A:     {domain.DirectionPrompt, domain.DirectionResponse},
	}
	out := map[string]bool{}
	for _, p := range protocols {
		ds, ok := by[domain.Protocol(strings.ToUpper(p))]
		if !ok {
			ds = by[domain.ProtocolLLMChat] // unknown protocol: assume everything, never hide an id
		}
		for _, d := range ds {
			out[string(d)] = true
		}
	}
	return out
}

// carriesAny reports whether an id with these directions applies; an id
// without directions applies everywhere.
func carriesAny(carried map[string]bool, dirs []string) bool {
	if len(dirs) == 0 {
		return true
	}
	for _, d := range dirs {
		if carried[d] {
			return true
		}
	}
	return false
}

// BuildRoutes rates every GatewayPolicy: the most severe risk first, then
// the most risks, then by name.
func BuildRoutes(cat *domain.Catalog, snap Snapshot) RoutesView {
	cov := BuildCoverage(cat, snap)
	var v RoutesView
	for _, gp := range snap.Routes {
		v.Routes = append(v.Routes, buildRoute(cov, snap, gp).Route)
	}
	sort.SliceStable(v.Routes, func(i, j int) bool {
		a, b := v.Routes[i].AllRisks(), v.Routes[j].AllRisks()
		if sa, sb := app.MostSevere(a), app.MostSevere(b); sa != sb {
			return sa > sb
		}
		if len(a) != len(b) {
			return len(a) > len(b)
		}
		return v.Routes[i].Policy.Name < v.Routes[j].Policy.Name
	})
	return v
}

func (s *Server) routesPage(r *http.Request, snap *Snapshot, _ user) any {
	return FilterRoutes(BuildRoutes(s.Catalog, *snap), r.URL.Query())
}

// BuildRoute rates the GatewayPolicy called name and reviews its settings,
// as its page shows them; false when there is none.
func BuildRoute(cat *domain.Catalog, snap Snapshot, name string) (RouteDetail, bool) {
	for _, gp := range snap.Routes {
		if gp.Name == name {
			return buildRoute(BuildCoverage(cat, snap), snap, gp), true
		}
	}
	return RouteDetail{}, false
}

func (s *Server) routePage(r *http.Request, snap *Snapshot, _ user) any {
	if d, ok := BuildRoute(s.Catalog, *snap, r.PathValue("name")); ok {
		return d
	}
	return notFound{"No GatewayPolicy is named " + r.PathValue("name") + "."}
}

// PluginRow is a plugin with what it detects and how well.
type PluginRow struct {
	Plugin  *v1alpha1.CiguaPlugin
	Pinned  bool // image pinned by digest (or not an image)
	IDs     []string
	Covered int // its ids that meet target
}

// PluginsView is the plugins page.
type PluginsView struct {
	Plugins                []PluginRow
	Ready, Verified, Total int
	Filters                FilterBar
}

// BuildPlugins lists CiguaPlugins: not ready or unverified first.
func BuildPlugins(cat *domain.Catalog, snap Snapshot) PluginsView {
	status := map[string]string{}
	for _, r := range BuildCoverage(cat, snap).Rows {
		status[r.ID] = r.Status
	}
	var v PluginsView
	for _, p := range snap.Plugins {
		row := PluginRow{Plugin: p, Pinned: p.Spec.Image == "" || strings.Contains(p.Spec.Image, "@sha256:"), IDs: p.Status.DetectionIDs}
		for _, id := range row.IDs {
			if s := status[id]; s == "meets target" || s == "deterministic" {
				row.Covered++
			}
		}
		if p.Status.Ready {
			v.Ready++
		}
		if p.Status.Verified {
			v.Verified++
		}
		v.Plugins = append(v.Plugins, row)
	}
	v.Total = len(v.Plugins)
	sort.SliceStable(v.Plugins, func(i, j int) bool {
		a, b := v.Plugins[i].Plugin, v.Plugins[j].Plugin
		if a.Status.Ready != b.Status.Ready {
			return !a.Status.Ready
		}
		if a.Status.Verified != b.Status.Verified {
			return !a.Status.Verified
		}
		return a.Name < b.Name
	})
	return v
}

func (s *Server) pluginsPage(r *http.Request, snap *Snapshot, _ user) any {
	return FilterPlugins(BuildPlugins(s.Catalog, *snap), r.URL.Query())
}

// BenchRow is one scorecard, rated against the target.
type BenchRow struct {
	domain.Scorecard
	IDs, Meets int
	Latest     bool // the newest scorecard of its detector and suite
}

// BenchView is the benchmarks page.
type BenchView struct {
	Rows      []BenchRow
	Detectors []Option
	Query     url.Values
	Pager     Pager
}

// BuildBench lists scorecards newest first, with the latest of each
// detector and suite marked.
func BuildBench(snap Snapshot, q url.Values) BenchView {
	v := BenchView{Query: q}
	var names []string
	for _, sc := range snap.Scorecards {
		names = append(names, sc.Detector)
	}
	v.Detectors = options(q, "detector", names...)
	v.Rows, v.Pager = paginate(benchRows(snap, q), q, PageSize)
	return v
}

// benchRows rates every scorecard matching the detector filter, newest first.
func benchRows(snap Snapshot, q url.Values) []BenchRow {
	latest := map[string]time.Time{}
	for _, sc := range snap.Scorecards {
		k := sc.Detector + "\x00" + sc.Suite
		if sc.Created.After(latest[k]) {
			latest[k] = sc.Created
		}
	}
	var rows []BenchRow
	for _, sc := range snap.Scorecards {
		if !match(q, "detector", sc.Detector) {
			continue
		}
		r := BenchRow{Scorecard: sc, IDs: len(sc.Detections), Latest: sc.Created.Equal(latest[sc.Detector+"\x00"+sc.Suite])}
		for _, d := range sc.Detections {
			if meets(d) {
				r.Meets++
			}
		}
		rows = append(rows, r)
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Created.After(rows[j].Created) })
	return rows
}

func (s *Server) benchPage(r *http.Request, snap *Snapshot, _ user) any {
	return BuildBench(*snap, r.URL.Query())
}

// SupplyView is the supply chain page.
type SupplyView struct {
	Policies      []PolicyRow
	Trust         []domain.TrustDecision
	TrustOK       bool // the trust source is configured
	TrustError    string
	Artifacts     []v1alpha1.AIAsset // models, MCP servers and skills
	Unsigned      int                // artifacts without a digest
	Malicious     []v1alpha1.AIAsset // assets matching a malicious-package advisory
	Revoked       int
	IntelOK       bool
	IntelSynced   time.Time
	AdmissionRows []ReportResult // posture results of supply-chain rules
	Filters       FilterBar
}

// PolicyRow is a ScanPolicy with whether anything enforces it: the spec's
// mode says what the policy asks for, its Ready condition says whether
// Kyverno enforces it.
type PolicyRow struct {
	*v1alpha1.ScanPolicy
	Enforcement
}

// Enforcement is what a ScanPolicy's status says about enforcement.
type Enforcement struct {
	// Enforced is true only for a policy in Enforce mode whose current spec
	// Kyverno reports ready: an Audit policy admits what fails it.
	Enforced bool
	// State is "enforced", "audit" (Kyverno runs it and admits what fails
	// it), "not enforced" or "not checked" (policy files have no status to
	// read).
	State string
	// Reason is the Ready condition's reason ("KyvernoNotInstalled"), or
	// why there is none.
	Reason string
	// Message is the condition's message.
	Message string
}

// readyReason is the only Ready reason with status True that says Kyverno
// runs the generated policy (adapters/inbound/k8s.ScanPolicyReconciler).
// An operator from before that check wrote True with reason Rendered as
// soon as it had applied the policy.
const readyReason = "KyvernoReady"

// stateNotEnforced is the Enforcement state of a policy nothing enforces.
const stateNotEnforced = "not enforced"

// ScanPolicyReady reports whether Kyverno runs sp's current spec: its Ready
// condition is True, with reason KyvernoReady, for sp's generation. The
// console's coverage counts only such a policy as a control in a cluster.
func ScanPolicyReady(sp *v1alpha1.ScanPolicy) bool {
	c := meta.FindStatusCondition(sp.Status.Conditions, "Ready")
	return c != nil && c.ObservedGeneration == sp.Generation && c.Status == metav1.ConditionTrue && c.Reason == readyReason
}

// scanPolicyEnforcement reads whether sp is enforced from its Ready
// condition (the operator sets it; a policy that nothing enforces reports
// KyvernoNotInstalled). A policy without a Ready condition, whose condition
// is for an older spec, or that is True for another reason than
// KyvernoReady, is not enforced; a ready policy in Audit mode is "audit".
// In local mode the policies are files: nothing reports enforcement, so it
// is not checked.
func scanPolicyEnforcement(mode string, sp *v1alpha1.ScanPolicy) Enforcement {
	if mode != "cluster" {
		return Enforcement{State: "not checked", Reason: "ConfigFile", Message: "read from files: the console does not know whether a cluster enforces it"}
	}
	c := meta.FindStatusCondition(sp.Status.Conditions, "Ready")
	switch {
	case c == nil:
		return Enforcement{State: stateNotEnforced, Reason: "NoStatus", Message: "the operator has not reported on this policy yet"}
	case c.ObservedGeneration != sp.Generation:
		return Enforcement{State: stateNotEnforced, Reason: "StaleStatus", Message: "the status is for an older version of the spec"}
	case c.Status != metav1.ConditionTrue:
		return Enforcement{State: stateNotEnforced, Reason: c.Reason, Message: c.Message}
	case c.Reason != readyReason:
		return Enforcement{State: stateNotEnforced, Reason: c.Reason, Message: "Ready without reason " + readyReason + ": nothing says Kyverno runs the policy (an operator from before that check)"}
	case sp.Spec.Mode == "Audit":
		return Enforcement{State: "audit", Reason: c.Reason, Message: "Kyverno runs the policy in audit mode: it reports images that fail and admits them"}
	}
	return Enforcement{Enforced: true, State: "enforced", Reason: c.Reason, Message: c.Message}
}

// supplyKinds are the asset kinds that are artifacts of the supply chain.
var supplyKinds = map[string]bool{"model": true, "mcp_server": true, "skill": true, "agents_md": true, "prompt": true}

// supplyRule reports whether a catalog id is about the supply chain: its
// category is supply_chain, or it maps to OWASP LLM03 (Supply Chain) or
// ASI04 (Agentic Supply Chain Vulnerabilities).
func supplyRule(cat *domain.Catalog, id string) bool {
	if cat == nil {
		return false
	}
	e, ok := cat.Lookup(domain.DetectionID(id))
	if !ok {
		return false
	}
	return string(e.Category) == "supply_chain" || slices.Contains(e.OWASPLLM, "LLM03:2025") || slices.Contains(e.OWASPAgentic, "ASI04")
}

// BuildSupply joins scan policies, trust decisions, inventoried artifacts
// and advisories.
func BuildSupply(cat *domain.Catalog, snap Snapshot, trust []domain.TrustDecision, intel Intel) SupplyView {
	v := SupplyView{Trust: trust, IntelSynced: intel.Updated}
	for _, sp := range snap.ScanPolicies {
		v.Policies = append(v.Policies, PolicyRow{ScanPolicy: sp, Enforcement: scanPolicyEnforcement(snap.Mode, sp)})
	}
	for _, t := range trust {
		if t.State == domain.TrustRevoked {
			v.Revoked++
		}
	}
	for _, a := range snap.Assets {
		if supplyKinds[a.Spec.Kind] {
			v.Artifacts = append(v.Artifacts, a)
			if a.Spec.Digest == "" {
				v.Unsigned++
			}
		}
	}
	for _, a := range annotate(snap.Assets, intel.Advisories) {
		if a.Spec.Properties[app.PropMalicious] == "true" {
			v.Malicious = append(v.Malicious, a)
		}
	}
	for _, f := range snap.Findings {
		if supplyRule(cat, f.Policy) {
			v.AdmissionRows = append(v.AdmissionRows, f)
		}
	}
	return v
}

func (s *Server) supplyPage(r *http.Request, snap *Snapshot, _ user) any {
	trust, terr := s.Data.Trust(r.Context())
	intel, ierr := s.Data.Intel(r.Context())
	v := BuildSupply(s.Catalog, *snap, trust, intel)
	v.TrustOK, v.TrustError = !isNotConfigured(terr), errText(terr)
	v.IntelOK = ierr == nil
	return FilterSupply(v, r.URL.Query())
}

// annotate runs app.MatchAdvisories over AIAssets and returns them with the
// advisory properties added.
func annotate(assets []v1alpha1.AIAsset, advs []domain.Advisory) []v1alpha1.AIAsset {
	if len(advs) == 0 {
		return nil
	}
	da := make([]domain.Asset, len(assets))
	for i, a := range assets {
		da[i] = domain.Asset{Kind: domain.AssetKind(a.Spec.Kind), Name: a.Spec.Name, Location: a.Spec.Location, Digest: a.Spec.Digest, Properties: a.Spec.Properties}
	}
	out := make([]v1alpha1.AIAsset, len(assets))
	for i, m := range app.MatchAdvisories(da, advs) {
		out[i] = assets[i]
		out[i].Spec.Properties = m.Properties
	}
	return out
}

// AffectedAsset is an inventoried package an advisory affects.
type AffectedAsset struct {
	Asset                          v1alpha1.AIAsset
	Advisories, Malicious, FixedIn string
	Severity                       string
}

// IntelView is the threat intel page.
type IntelView struct {
	Intel      Intel
	Configured bool
	Error      string
	Affected   []AffectedAsset
	Advisories []domain.Advisory
	Pager      Pager
	Query      url.Values
	Malicious  int
}

// BuildIntel lists advisories (malicious and most severe first) and the
// inventoried packages they affect.
func BuildIntel(snap Snapshot, in Intel, q url.Values) IntelView {
	v := IntelView{Intel: in, Configured: true, Query: q}
	for _, a := range annotate(snap.Assets, in.Advisories) {
		p := a.Spec.Properties
		if p[app.PropAdvisories] == "" && p[app.PropMalicious] != "true" {
			continue
		}
		v.Affected = append(v.Affected, AffectedAsset{Asset: a, Advisories: p[app.PropAdvisories], Malicious: p[app.PropMaliciousID],
			FixedIn: p[app.PropFixedIn], Severity: p[app.PropAdvSeverity]})
	}
	sort.SliceStable(v.Affected, func(i, j int) bool { return v.Affected[i].Malicious > v.Affected[j].Malicious })
	for _, a := range in.Advisories {
		if a.Malicious {
			v.Malicious++
		}
	}
	v.Advisories, v.Pager = paginate(filterAdvisories(in.Advisories, q), q, PageSize)
	return v
}

// filterAdvisories applies the q and kind filters, malicious and most
// severe first.
func filterAdvisories(all []domain.Advisory, q url.Values) []domain.Advisory {
	needle := q.Get("q")
	var advs []domain.Advisory
	for _, a := range all {
		names := []string{a.ID, a.Summary}
		names = append(names, a.Aliases...)
		for _, ap := range a.Affected {
			names = append(names, ap.Name)
		}
		if contains(needle, names...) && (q.Get("kind") == "" || (q.Get("kind") == "malicious") == a.Malicious) {
			advs = append(advs, a)
		}
	}
	sort.SliceStable(advs, func(i, j int) bool {
		if advs[i].Malicious != advs[j].Malicious {
			return advs[i].Malicious
		}
		if advs[i].Severity != advs[j].Severity {
			return advs[i].Severity > advs[j].Severity
		}
		return advs[i].Modified.After(advs[j].Modified)
	})
	return advs
}

func (s *Server) intelPage(r *http.Request, snap *Snapshot, _ user) any {
	in, err := s.Data.Intel(r.Context())
	if isNotConfigured(err) {
		return IntelView{}
	}
	v := BuildIntel(*snap, in, r.URL.Query())
	v.Error = errText(err)
	return v
}

// LibraryView is the red-team attack library.
type LibraryView struct {
	Probes                      []Probe
	Pager                       Pager
	Query                       url.Values
	Categories, Sources, Suites []Option
	Total, MultiTurn            int
	ByCategory                  []Count
}

// BuildLibrary filters the attack library by category, source, suite and text.
func BuildLibrary(probes []Probe, q url.Values) LibraryView {
	v := LibraryView{Query: q, Total: len(probes)}
	var cats, srcs, suites []string
	byCat := map[string]float64{}
	for _, p := range probes {
		cats, srcs = append(cats, p.Category), append(srcs, p.Source)
		suites = append(suites, p.Suites...)
		byCat[p.Category]++
		if p.Turns > 1 {
			v.MultiTurn++
		}
	}
	for k, n := range byCat {
		v.ByCategory = append(v.ByCategory, Count{Label: k, Value: n})
	}
	sort.Slice(v.ByCategory, func(i, j int) bool { return v.ByCategory[i].Value > v.ByCategory[j].Value })
	v.Categories, v.Sources, v.Suites = options(q, fieldCategory, cats...), options(q, "source", srcs...), options(q, "suite", suites...)
	var rows []Probe
	for _, p := range probes {
		inSuite := q.Get("suite") == ""
		for _, s := range p.Suites {
			inSuite = inSuite || s == q.Get("suite")
		}
		if inSuite && match(q, fieldCategory, p.Category) && match(q, "source", p.Source) &&
			contains(q.Get("q"), append([]string{p.ID, p.Detection}, p.Tags...)...) {
			rows = append(rows, p)
		}
	}
	v.Probes, v.Pager = paginate(rows, q, PageSize)
	return v
}

func (s *Server) libraryPage(r *http.Request, _ *Snapshot, _ user) any {
	return BuildLibrary(s.Probes, r.URL.Query())
}

// AssetDetail is one AIAsset with everything that refers to it.
type AssetDetail struct {
	Asset     v1alpha1.AIAsset
	Register  *RegisterRow
	Posture   []ReportResult
	Policies  []*v1alpha1.AgentPolicy // for agents: the policies that govern it
	Annotated map[string]string       // properties including advisory matches
	// Graph is what the entity graph knows of the asset (ADR-0081).
	Graph AssetGraph
}

// Heading is the page title: the asset's name.
func (d AssetDetail) Heading() string { return d.Asset.Spec.Name }

// BuildAssetDetail finds the asset by namespace and name.
func BuildAssetDetail(snap Snapshot, in Intel, ns, name string, now time.Time) (AssetDetail, bool) {
	ann := annotate(snap.Assets, in.Advisories)
	for i, a := range snap.Assets {
		if a.Spec.Name != name || a.Namespace != ns {
			continue
		}
		d := AssetDetail{Asset: a, Annotated: a.Spec.Properties}
		if ann != nil {
			d.Annotated = ann[i].Spec.Properties
		}
		if a.Spec.Register != nil {
			r := registerRow(a, *a.Spec.Register, now)
			d.Register = &r
		}
		// A result that names its asset's id belongs to that asset only;
		// one that does not is matched by name, as before it could.
		id := assetOf(a).ID
		for _, f := range snap.Findings {
			if f.AssetID == id || f.AssetID == "" && strings.Contains(f.Resource, name) {
				d.Posture = append(d.Posture, f)
			}
		}
		if a.Spec.Kind == "agent" {
			for _, p := range snap.AgentPolicies {
				if governs(p, a.Spec.Location) || governs(p, a.Spec.Name) {
					d.Policies = append(d.Policies, p)
				}
			}
		}
		return d, true
	}
	return AssetDetail{}, false
}

func (s *Server) assetPage(r *http.Request, snap *Snapshot, _ user) any {
	in, _ := s.Data.Intel(r.Context())
	q := r.URL.Query()
	d, ok := BuildAssetDetail(*snap, in, q.Get("ns"), q.Get("name"), s.now())
	if !ok {
		return notFound{"No AIAsset is named " + q.Get("name") + "."}
	}
	d.Graph = s.correlate(r.Context(), snap, graphRanges[0]).assetGraph(d.Asset)
	return d
}
