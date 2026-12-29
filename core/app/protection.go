package app

import (
	"maps"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/ayege/cigua/core/domain"
)

// Protection review: the settings of an AgentPolicy, a gateway route or a
// SecurityProfile that weaken the protection Cigua gives. Each risk is a
// setting that lets through something the default would stop, or a
// detection that is off; a setting stricter than the default is never a
// risk. The console, `cigua coverage` and the CG-POS-028 findings all come
// from here, so they say the same thing.

// IDWeakProtection is the posture id of a setting that weakens protection.
const IDWeakProtection domain.DetectionID = "CG-POS-028"

// ProtectionRisk is one setting that weakens protection.
type ProtectionRisk struct {
	Setting  string          // the YAML field, e.g. spec.flow.mode
	Severity domain.Severity // high: an attack the default stops gets through
	Message  string          // what happens, in plain words
	Fix      string          // the change that removes the risk
}

// RouteFacts are what the caller knows about a route beyond its settings.
type RouteFacts struct {
	ProfileLoaded bool // the route's profile is loaded (the default profile always is)
	// NotDeployed counts measured detections whose plugin is not ready;
	// Disabled counts detections the profile turns off. Both are 0 when the
	// caller does not rate coverage.
	NotDeployed, Disabled int
	// Unserved lists the detections the route's profile names itself and no
	// ready plugin checks: its author expects them to act. They are not in
	// NotDeployed. Empty when the caller does not rate coverage.
	Unserved []domain.DetectionID
}

// ReviewAgentPolicy returns the settings of p that weaken its protection,
// most severe first.
func ReviewAgentPolicy(p domain.AgentPolicy) []ProtectionRisk {
	var out []ProtectionRisk
	add := func(setting string, sev domain.Severity, msg, fix string) {
		out = append(out, ProtectionRisk{Setting: setting, Severity: sev, Message: msg, Fix: fix})
	}
	// agent.rego: a call no rule matches takes the default action.
	if p.DefaultAction == domain.ActionAllow || p.DefaultAction == domain.ActionFlag {
		add("spec.defaultAction", domain.SeverityHigh,
			"a tool no rule names is allowed (defaultAction: "+p.DefaultAction.String()+"), so the policy is not zero trust",
			"set spec.defaultAction: block (the default) and list each tool in allow or requireApproval")
	}
	for _, r := range p.Allow {
		if orStar(r.Server) == "*" && orStar(r.Tool) == "*" && len(r.Args) == 0 {
			add("spec.allow", domain.SeverityHigh, "an allow rule for */* authorizes every tool call",
				"replace it with rules that name each server and tool")
		}
	}
	// flow.rego: monitor neither blocks nor holds (flow_block, flow_approve).
	if p.FlowMode == domain.FlowMonitor {
		add("spec.flow.mode", domain.SeverityHigh,
			"flow control only reports (monitor): a privileged or egress call that untrusted content chose or filled runs",
			"set spec.flow.mode: approve (a person decides) or strict (block) once the rollout is reviewed")
	}
	// flow.rego holds only privileged and egress calls (sensitive_class);
	// ClassOf takes the first entry that matches, and a tool no entry names
	// is privileged.
	for _, c := range p.ToolClasses {
		if c.Class != domain.ClassRead && c.Class != domain.ClassWrite {
			continue
		}
		switch {
		case c.Server == domain.HostedServer:
			// hostedClass: provider-run tools are egress unless named here.
			add("spec.toolClasses", domain.SeverityHigh,
				"provider-run tools ("+orStar(c.Tool)+" on server hosted) are classed "+string(c.Class)+
					": untrusted content can make the provider search or fetch with its values",
				"remove the entry; provider-run tools are egress by default")
		case orStar(c.Tool) == "*" && orStar(c.Server) == "*":
			add("spec.toolClasses", domain.SeverityHigh,
				"every tool no earlier entry names is classed "+string(c.Class)+
					", so flow control holds none of them after untrusted content",
				"classify tools by name; a tool no entry names is privileged")
		case orStar(c.Tool) == "*":
			add("spec.toolClasses", domain.SeverityMedium,
				"every tool of server "+c.Server+" is classed "+string(c.Class)+
					", so flow control holds none of them after untrusted content",
				"classify the server's tools by name; a tool no entry names is privileged")
		}
	}
	for _, e := range p.EgressDestinations {
		if d, err := domain.ParseEgressDestination(e); err == nil && singleLabel(d.Host) {
			// hostAllowed: an entry allows the host and every subdomain, so
			// a top-level domain allows every site under it.
			add("spec.flow.egressDestinations", domain.SeverityMedium,
				"egress destination "+e+" has no dot: after untrusted content it allows "+d.Host+" and every host ending in ."+d.Host+
					" (for a top-level domain, every site under it)",
				"name the full hosts the agent sends data to")
		}
	}
	if p.SessionSource == domain.SessionSourceClient {
		add("spec.sessionSource", domain.SeverityMedium,
			"the client's own session id counts (sessionSource: client): a hijacked agent can pick its session, "+
				"and approvals, plans and session-bound grants follow that id",
			"use verified (the default): a session claim signed with spec.sessionKeys, the gateway's session or the Scan API key's task")
	}
	for _, r := range p.AllowedPeers {
		if domain.PatternSpansTrustDomains(r) {
			add("spec.allowedPeers", domain.SeverityMedium, "these agents may call agents of more than one trust domain over A2A (allowedPeers: "+r+")",
				"list the peers' SPIFFE ids, or a glob inside your trust domain")
		}
	}
	// a2a.go: a delegate uses the A2A contexts and tasks these agents own
	// (ADR-0048 amendment 3). A pattern is within one trust domain, but
	// "spiffe://td/*" or "spiffe://td/ns/*" hands them to every identity of it.
	for _, r := range p.A2ADelegates {
		if domain.PatternIsWholeTrustDomain(r) || domain.PatternSpansTrustDomains(r) {
			add("spec.a2a.delegates", domain.SeverityMedium,
				"every identity of a trust domain, or of every namespace in it, may use the A2A contexts and tasks these agents own (a2a.delegates: "+r+")",
				"list the delegates' SPIFFE ids, or a glob for one namespace or service account")
		}
	}
	// The console asks to confirm only calls of tools classed
	// privileged; the guard treats an unclassified tool as privileged.
	for _, r := range p.RequireApproval {
		if !classNamed(p.ToolClasses, r.Server, r.Tool) {
			add("spec.requireApproval", domain.SeverityLow,
				"approval tool "+orStar(r.Server)+"/"+orStar(r.Tool)+" has no toolClasses entry: the guard treats it as privileged, "+
					"but the console approves it in one step, without the confirm page",
				"add a toolClasses entry for it (privileged for money, identity, deletion or code execution)")
		}
	}
	if c := p.Containment; c != nil && !c.Enforce {
		add("spec.containment.enforce", domain.SeverityMedium,
			"containment detects only: Tetragon and Falco report a violating process but nothing stops it, and the NetworkPolicy is not applied",
			"set spec.containment.enforce: true after a detect-only run shows no false alarms")
	}
	return sortRisks(out)
}

// ReviewProfile returns the settings of p that weaken inspection, most
// severe first.
func ReviewProfile(p domain.Profile) []ProtectionRisk {
	var out []ProtectionRisk
	add := func(setting string, sev domain.Severity, msg, fix string) {
		out = append(out, ProtectionRisk{Setting: setting, Severity: sev, Message: msg, Fix: fix})
	}
	for _, d := range []domain.Direction{domain.DirectionToolCall, domain.DirectionToolResult} {
		if p.FailureMode(d) == domain.FailOpen {
			add("spec.failureModes."+string(d), domain.SeverityHigh,
				strings.ToLower(strings.ReplaceAll(string(d), "_", " "))+"s pass uninspected when a detector fails or times out",
				"remove the entry; tool calls and results fail closed by default")
		}
	}
	if p.Streaming.Windowed() {
		add("spec.streaming.mode", domain.SeverityMedium,
			"streamed replies are released in windows: text released before a late detection has already reached the client",
			"use mode buffered (the default) unless the route accepts this")
	}
	if p.Multimodal.UnresolvedAction(domain.DirectionPrompt) == domain.ActionFlag {
		add("spec.multimodal.unresolved", domain.SeverityLow,
			"media no extractor can read passes in prompts and replies with a flag, and so does HTML inspected only as raw markup, "+
				"in tool calls and results too (other media is always blocked there)",
			"set spec.multimodal.unresolved: block, or deploy an Extractor plugin for the media types you carry")
	}
	if !p.Session.Enabled {
		add("spec.session.enabled", domain.SeverityLow,
			"attacks across turns are not assessed: crescendo escalation, probing after blocks, slow exfiltration",
			"set spec.session.enabled: true")
	}
	return sortRisks(out)
}

// ReviewThresholds returns the rules of p that never fire because their
// threshold is below the lowest score every detector that implements the id
// reports (CoverageSource.ReportsFrom): such a detector sends nothing near
// the threshold. A detector that reports every score, or lowers its floor to
// the guard's report_floor, or a source with no stated floor, means the rule
// can fire. Shadow and unknown ids are not reviewed. A threshold of
// 0.5 or more is reviewed too: a detector that states a higher floor than
// the default leaves a rule between the two inert, and the guard sends no
// report_floor for it.
func ReviewThresholds(p domain.Profile, sources []CoverageSource) []ProtectionRisk {
	var out []ProtectionRisk
	for _, id := range slices.Sorted(maps.Keys(p.Detections)) {
		r := p.Detections[id]
		if !r.Enabled {
			continue
		}
		floor, served := math.Inf(1), false
		for _, s := range sources {
			if !slices.Contains(s.IDs, id) {
				continue
			}
			served = true
			if s.ReportsFrom <= r.Threshold { // 0: reports every score, or lowers its floor
				floor = 0
				break
			}
			floor = min(floor, s.ReportsFrom)
		}
		if !served || floor == 0 {
			continue
		}
		out = append(out, ProtectionRisk{Setting: "spec.detections[" + string(id) + "].threshold", Severity: domain.SeverityMedium,
			Message: string(id) + " has threshold " + strconv.FormatFloat(r.Threshold, 'f', -1, 64) + ", below " + strconv.FormatFloat(floor, 'f', -1, 64) +
				", the lowest score its detectors report: the rule never fires",
			Fix: "raise the threshold to " + strconv.FormatFloat(floor, 'f', -1, 64) + ", or use a detector that reads the report_floor attribute"})
	}
	return out
}

// ReviewRoute returns the settings of a gateway route that weaken its
// protection, most severe first. The route's profile is reviewed apart
// (ReviewProfile).
func ReviewRoute(r domain.GatewayRoute, f RouteFacts) []ProtectionRisk {
	var out []ProtectionRisk
	add := func(setting string, sev domain.Severity, msg, fix string) {
		out = append(out, ProtectionRisk{Setting: setting, Severity: sev, Message: msg, Fix: fix})
	}
	if r.FailureMode == "open" {
		add("spec.failureMode", domain.SeverityHigh, "fails open: traffic passes uninspected when the guard is unavailable",
			"set spec.failureMode: closed")
	}
	if !f.ProfileLoaded {
		add("spec.profile", domain.SeverityHigh, "profile "+r.Profile+" is not loaded",
			"apply the SecurityProfile "+r.Profile+" or correct spec.profile")
	}
	if r.Carries(domain.ProtocolMCP) && !r.MCPAuth {
		add("spec.mcpAuth", domain.SeverityMedium, "MCP without OAuth (mcpAuth)",
			"set spec.mcpAuth so the route checks MCP access tokens (OAuth 2.1)")
	}
	if r.RequestsPerMinute == 0 && r.TokensPerMinute == 0 {
		add("spec.requestsPerMinute", domain.SeverityLow, "no rate or token limit",
			"set spec.requestsPerMinute or spec.tokensPerMinute")
	}
	if len(f.Unserved) > 0 {
		ids := make([]string, len(f.Unserved))
		for i, id := range f.Unserved {
			ids[i] = string(id)
		}
		add("spec.profile", domain.SeverityHigh, "profile "+r.Profile+" names "+strings.Join(ids, ", ")+", which no ready plugin checks: the rule never acts",
			"deploy a plugin that provides it (the chart's mlDetectors.enabled for injection, personal data and toxicity), or remove the rule")
	}
	if f.NotDeployed > 0 {
		add("plugins", domain.SeverityMedium, countPhrase(f.NotDeployed, "measured detection has", "measured detections have")+" no ready plugin",
			"deploy the plugins the route's detections need")
	}
	if f.Disabled > 0 {
		add("spec.detections", domain.SeverityLow, countPhrase(f.Disabled, "detection is", "detections are")+" disabled",
			"enable them in the route's SecurityProfile, or accept the gap")
	}
	return sortRisks(out)
}

// UnloadableRisk is the risk of a policy the guard cannot load: it refuses
// the configuration, so nothing it says applies.
func UnloadableRisk(err error) ProtectionRisk {
	return ProtectionRisk{Setting: "spec", Severity: domain.SeverityHigh, Message: "the policy does not load: " + err.Error(),
		Fix: "correct the field the error names"}
}

// ProtectionFindings turns the risks of one object (kind AgentPolicy,
// GatewayPolicy or SecurityProfile) into CG-POS-028 findings.
func ProtectionFindings(kind, name string, risks []ProtectionRisk) []domain.Finding {
	out := make([]domain.Finding, 0, len(risks))
	for _, r := range risks {
		out = append(out, domain.Finding{DetectionID: IDWeakProtection, Title: "Setting weakens protection",
			Category: domain.CategoryPosture, Severity: r.Severity, Source: "protection-review",
			Resource: domain.Resource{Kind: kind, Name: name}, Message: kind + " " + name + ": " + r.Message,
			Remediation: r.Fix, Attributes: map[string]string{"setting": r.Setting}})
	}
	return out
}

// ProtectionConfig is a guard configuration in domain form, for
// ReviewConfig.
type ProtectionConfig struct {
	Agents   []domain.AgentPolicy
	Routes   []domain.GatewayRoute
	Profiles []domain.Profile
	// Unloadable are objects the guard refuses to load.
	Unloadable []UnloadableObject
	// Sources are the detectors that run, to review thresholds against what
	// they report (ReviewThresholds) and to label the bring-your-own ones
	// (ReviewDetectors, ADR-0079); none: neither is reviewed.
	Sources []CoverageSource
	// Catalog says which directions and categories an id has, for the
	// review of an admitted-only profile; nil: every id counts.
	Catalog *domain.Catalog
}

// UnloadableObject is a policy object that does not convert.
type UnloadableObject struct {
	Kind, Name string
	Err        error
}

// ReviewConfig returns the CG-POS-028 findings of a whole configuration:
// every AgentPolicy, route and profile (and, for a profile that admits only
// admitted detectors, each id left with none), then the CG-POS-030 finding
// of each bring-your-own detector (ReviewDetectors). A route on the built-in default
// profile has that profile reviewed too, so the result matches what the
// console shows per page.
func ReviewConfig(c ProtectionConfig) []domain.Finding {
	loaded := map[string]bool{}
	for _, p := range c.Profiles {
		loaded[p.Name] = true
	}
	var out []domain.Finding
	for _, u := range c.Unloadable {
		out = append(out, ProtectionFindings(u.Kind, u.Name, []ProtectionRisk{UnloadableRisk(u.Err)})...)
	}
	for _, a := range c.Agents {
		out = append(out, ProtectionFindings("AgentPolicy", a.Name, ReviewAgentPolicy(a))...)
	}
	builtin := false
	for _, r := range c.Routes {
		out = append(out, ProtectionFindings("GatewayPolicy", r.Name, ReviewRoute(r, RouteFacts{ProfileLoaded: ProfileLoaded(r.Profile, loaded)}))...)
		builtin = builtin || BuiltinProfile(r.Profile, loaded)
	}
	profiles := c.Profiles
	if builtin {
		profiles = append(slices.Clone(profiles), domain.DefaultProfile())
	}
	for _, p := range profiles {
		out = append(out, ProtectionFindings("SecurityProfile", p.Name, ReviewProfileWith(c.Catalog, p, c.Sources))...)
	}
	return append(out, ReviewDetectors(c.Sources)...)
}

// ReviewProfileWith returns the risks of profile p with the detectors that
// run (sources): its own settings (ReviewProfile), each threshold below what
// its detectors report (ReviewThresholds) and, for a profile that lets only
// admitted detectors decide, each id left with none (ReviewAdmitted), most
// severe first. ReviewConfig and the console's route pages review a profile
// with it. cat says which categories an id has (nil: every id counts).
func ReviewProfileWith(cat *domain.Catalog, p domain.Profile, sources []CoverageSource) []ProtectionRisk {
	risks := append(ReviewProfile(p), ReviewThresholds(p, sources)...)
	if p.AdmittedOnly() {
		risks = append(risks, ReviewAdmitted(cat, p, sources)...)
	}
	return sortRisks(risks)
}

// ProfileLoaded reports whether a route's profile name resolves: "" and
// "default" fall back to the built-in profile when none is loaded.
func ProfileLoaded(name string, loaded map[string]bool) bool {
	return name == "" || name == "default" || loaded[name]
}

// BuiltinProfile reports whether a route with this profile name runs the
// built-in default profile.
func BuiltinProfile(name string, loaded map[string]bool) bool {
	return (name == "" || name == "default") && !loaded["default"]
}

// MostSevere returns the highest severity among risks (SeverityUnknown when
// there are none).
func MostSevere(risks []ProtectionRisk) domain.Severity {
	var top domain.Severity
	for _, r := range risks {
		top = max(top, r.Severity)
	}
	return top
}

func sortRisks(rs []ProtectionRisk) []ProtectionRisk {
	sort.SliceStable(rs, func(i, j int) bool { return rs[i].Severity > rs[j].Severity })
	return rs
}

// classNamed reports whether a toolClasses entry matches a rule's server
// and tool, read as names (a rule's glob is matched literally).
func classNamed(classes []domain.ToolClass, server, tool string) bool {
	for _, c := range classes {
		if domain.GlobMatch(orStar(c.Server), orStar(server)) && domain.GlobMatch(orStar(c.Tool), orStar(tool)) {
			return true
		}
	}
	return false
}

// singleLabel reports a host entry with no dot that is not an IP address:
// a cluster service name or a top-level domain.
func singleLabel(host string) bool {
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	return host != "" && !strings.Contains(host, ".")
}

// countPhrase formats "1 thing is" or "3 things are".
func countPhrase(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}
