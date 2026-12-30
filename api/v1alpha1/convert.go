package v1alpha1

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/core/domain"
)

// RuleChange is one detection rule of a SecurityProfile before and after
// WithThresholds; Old is nil for a rule it added. It is not an API type.
// +kubebuilder:object:generate=false
type RuleChange struct {
	Old *DetectionRule
	New DetectionRule
}

// WithThresholds returns a copy of the profile with the threshold of each
// id in t set on its rule, or on a new rule after the others (which then
// takes the default action), and the rules it changed, by id.
func (p *SecurityProfile) WithThresholds(t map[domain.DetectionID]float64) (*SecurityProfile, []RuleChange) {
	out := p.DeepCopy()
	var changes []RuleChange
	for _, id := range slices.Sorted(maps.Keys(t)) {
		v := strconv.FormatFloat(t[id], 'f', -1, 64)
		i := slices.IndexFunc(out.Spec.Detections, func(r DetectionRule) bool { return r.ID == string(id) })
		if i < 0 {
			out.Spec.Detections = append(out.Spec.Detections, DetectionRule{ID: string(id), Threshold: v})
			changes = append(changes, RuleChange{New: out.Spec.Detections[len(out.Spec.Detections)-1]})
			continue
		}
		old := out.Spec.Detections[i]
		out.Spec.Detections[i].Threshold = v
		changes = append(changes, RuleChange{Old: &old, New: out.Spec.Detections[i]})
	}
	return out, changes
}

// String is the rule as a YAML flow mapping, the form the example profiles
// use: {id: CG-DLP-001, action: redact, threshold: "0.7"}. It is written
// from the rule's JSON form, so the keys are its json tags, in field order,
// and a field the rule leaves empty is left out. Each value is
// written as YAML writes it: plain, or quoted when it would read as another
// type, as a threshold would.
func (r DetectionRule) String() string {
	// Strings, a bool pointer and an int: marshaling cannot fail, and each
	// value is one token.
	b, _ := json.Marshal(r)
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	_, _ = dec.Token() // {
	var parts []string
	for dec.More() {
		k, _ := dec.Token()
		v, _ := dec.Token()
		y, _ := yaml.Marshal(v)
		parts = append(parts, fmt.Sprint(k)+": "+strings.TrimSuffix(string(y), "\n"))
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

// ToDomain converts a SecurityProfile into the domain profile, starting from
// domain.DefaultProfile so unset fields keep safe defaults.
func (p *SecurityProfile) ToDomain() (domain.Profile, error) {
	out := domain.DefaultProfile()
	if p.Name != "" {
		out.Name = p.Name
	}
	s := p.Spec
	if s.DefaultAction != "" {
		a, err := domain.ParseAction(s.DefaultAction)
		if err != nil {
			return out, err
		}
		out.DefaultAction = a
	}
	for _, r := range s.Detections {
		rule := domain.DetectionRule{Enabled: true, Action: out.DefaultAction, Threshold: 0.5}
		if r.Enabled != nil {
			rule.Enabled = *r.Enabled
		}
		if r.Action != "" {
			a, err := domain.ParseAction(r.Action)
			if err != nil {
				return out, fmt.Errorf("detection %s: %w", r.ID, err)
			}
			rule.Action, rule.ActionSet = a, true
		}
		if r.Threshold != "" {
			f, err := strconv.ParseFloat(r.Threshold, 64)
			if err != nil || f < 0 || f > 1 {
				return out, fmt.Errorf("detection %s: threshold %q must be 0..1", r.ID, r.Threshold)
			}
			rule.Threshold = f
		}
		if r.MinDetectors < 0 {
			return out, fmt.Errorf("detection %s: minDetectors %d must be at least 1", r.ID, r.MinDetectors)
		}
		rule.MinDetectors = r.MinDetectors
		// As the CRD's enum and CEL rule refuse them, so a laptop refuses
		// them too.
		if r.Detector != "" && r.Detector != domain.DetectorAuto {
			return out, fmt.Errorf("detection %s: detector %q must be %s", r.ID, r.Detector, domain.DetectorAuto)
		}
		if r.Detector != "" && r.MinDetectors > 1 {
			return out, fmt.Errorf("detection %s: detector: auto counts one detector, so minDetectors must be 1", r.ID)
		}
		rule.Detector = r.Detector
		if r.Severity != "" {
			sev, err := domain.ParseSeverity(r.Severity)
			if err != nil || sev == domain.SeverityUnknown || r.Severity != strings.ToLower(r.Severity) {
				return out, fmt.Errorf("detection %s: severity %q must be info, low, medium, high or critical", r.ID, r.Severity)
			}
			rule.Severity = sev
		}
		out.Detections[domain.DetectionID(r.ID)] = rule
	}
	// Keys and values as the CRD rules spell them, so a file refused by the
	// API server is refused on a laptop too. An unknown key, such as a
	// lower-case "prompt", would otherwise leave its direction at the
	// default while the profile reads as set. Sorted, so the error
	// names the same key every time.
	for _, dir := range slices.Sorted(maps.Keys(s.FailureModes)) {
		d, err := domain.ParseDirection(dir)
		if err != nil {
			return out, fmt.Errorf("failureModes: %w, in upper case", err)
		}
		m := s.FailureModes[dir]
		if m != string(domain.FailOpen) && m != string(domain.FailClosed) {
			return out, fmt.Errorf("failureModes.%s: %q must be open or closed", dir, m)
		}
		out.FailureModes[d] = domain.FailureMode(m)
	}
	if s.FailOn != "" {
		sev, err := domain.ParseSeverity(s.FailOn)
		if err != nil {
			return out, err
		}
		out.FailOn = sev
	}
	if s.MaxRiskScore != nil {
		out.MaxRiskScore = *s.MaxRiskScore
	}
	if s.MaxRiskRegression != nil {
		out.MaxRiskRegression = *s.MaxRiskRegression
	}
	if s.DetectorTimeoutMS > 0 {
		out.DetectorTimeout = time.Duration(s.DetectorTimeoutMS) * time.Millisecond
	}
	out.Languages, out.AllowedTopics, out.BlockedTopics = s.Languages, s.AllowedTopics, s.BlockedTopics
	out.AllowedRenderDomains = s.AllowedRenderDomains
	if m := s.Multimodal; m != nil {
		out.Multimodal.Limits = domain.MultimodalLimits{MaxBytes: m.MaxBytes, MaxPages: m.MaxPages, MaxFrames: m.MaxFrames,
			MaxSeconds: m.MaxSeconds, MaxTextBytes: m.MaxTextBytes, Timeout: time.Duration(m.TimeoutMS) * time.Millisecond}
		if m.Unresolved != "" {
			a, err := domain.ParseAction(m.Unresolved)
			if err != nil {
				return out, err
			}
			if a == domain.ActionAllow {
				return out, fmt.Errorf("multimodal.unresolved: allow is not accepted (uninspected content is never passed silently)")
			}
			out.Multimodal.Unresolved = a
		}
	}
	if st := s.Streaming; st != nil {
		switch domain.StreamMode(st.Mode) {
		case "", domain.StreamBuffered, domain.StreamWindowed:
		default:
			return out, fmt.Errorf("streaming.mode: %q is not buffered or windowed", st.Mode)
		}
		if st.WindowBytes < 0 {
			return out, fmt.Errorf("streaming.windowBytes: must not be negative")
		}
		out.Streaming = domain.StreamingPolicy{Mode: domain.StreamMode(st.Mode), WindowBytes: st.WindowBytes}
	}
	if ss := s.Session; ss != nil {
		sp, err := ss.toDomain()
		if err != nil {
			return out, err
		}
		out.Session = sp
	}
	if ds := s.Detectors; ds != nil {
		src, ok := domain.ParseDetectorSource(ds.Source)
		if !ok {
			return out, fmt.Errorf("detectors.source: %q is not any or admitted", ds.Source)
		}
		out.DetectorSource = src
	}
	if in := s.Injection; in != nil {
		out.Injection = domain.InjectionPolicy{UserPrompts: domain.UserPrompts(in.UserPrompts), UntrustedContent: domain.UntrustedContent(in.UntrustedContent)}
		switch out.Injection.UserPrompts {
		case "", domain.UserPromptsTrusted, domain.UserPromptsUntrusted:
		default:
			return out, fmt.Errorf("injection.userPrompts: %q is not trusted or untrusted", in.UserPrompts)
		}
		switch out.Injection.UntrustedContent {
		case "", domain.UntrustedContentRestrict, domain.UntrustedContentBlock:
		default:
			return out, fmt.Errorf("injection.untrustedContent: %q is not restrict or block", in.UntrustedContent)
		}
	}
	return out, nil
}

func (ss *SessionSpec) toDomain() (domain.SessionPolicy, error) {
	out := domain.SessionPolicy{Enabled: ss.Enabled, MinTurns: ss.MinTurns, Window: ss.Window, MaxBlocks: ss.MaxBlocks,
		MaxIdentityBlocks: ss.MaxIdentityBlocks, ExfilCount: ss.ExfilCount,
		BlockWindow: time.Duration(ss.BlockWindowSeconds) * time.Second, TTL: time.Duration(ss.TTLSeconds) * time.Second}
	for _, f := range []struct {
		name, v string
		dst     *float64
	}{{"floor", ss.Floor, &out.Floor}, {"minRise", ss.MinRise, &out.MinRise}} {
		if f.v == "" {
			continue
		}
		x, err := strconv.ParseFloat(f.v, 64)
		if err != nil || x <= 0 || x >= 1 {
			return out, fmt.Errorf("session.%s: %q must be between 0 and 1", f.name, f.v)
		}
		*f.dst = x
	}
	for _, n := range []struct {
		name string
		v    int
	}{{"minTurns", ss.MinTurns}, {"window", ss.Window}, {"maxBlocks", ss.MaxBlocks}, {"maxIdentityBlocks", ss.MaxIdentityBlocks},
		{"blockWindowSeconds", ss.BlockWindowSeconds}, {"exfilCount", ss.ExfilCount}, {"ttlSeconds", ss.TTLSeconds}} {
		if n.v < 0 {
			return out, fmt.Errorf("session.%s: must not be negative", n.name)
		}
	}
	if ss.Window > domain.MaxSessionTurns {
		return out, fmt.Errorf("session.window: at most %d turns are kept", domain.MaxSessionTurns)
	}
	if ss.MinTurns > 0 && ss.Window > 0 && ss.MinTurns > ss.Window {
		return out, fmt.Errorf("session.minTurns (%d) must not exceed session.window (%d)", ss.MinTurns, ss.Window)
	}
	return out, nil
}

// ToDomain converts a GatewayPolicy into the settings that decide how its
// route is protected (app.ReviewRoute). It cannot fail: every field is
// optional.
func (g *GatewayPolicy) ToDomain() domain.GatewayRoute {
	s := g.Spec
	return domain.GatewayRoute{Name: g.Name, Profile: s.Profile, FailureMode: s.FailureMode, Protocols: s.Protocols,
		MCPAuth: s.MCPAuth != nil, RequestsPerMinute: s.RequestsPerMinute, TokensPerMinute: s.TokensPerMinute}
}

// Warnings names the deprecated fields p sets, one message each, as
// "AgentPolicy NAME: ...". A CRD cannot warn per field, so the operator
// turns them into Warning events and the loaders into warnings (ADR-0066).
// They never stop a load.
func (p *AgentPolicy) Warnings() []string {
	if p.Spec.Profile == "" {
		return nil
	}
	return []string{fmt.Sprintf("AgentPolicy %s: spec.profile %q is deprecated and never applied (B307): the agent's traffic is inspected with its route's SecurityProfile or the guard's default; remove the field, which v1 drops", p.Name, p.Spec.Profile)}
}

// ToDomain converts an AgentPolicy into the domain form.
func (p *AgentPolicy) ToDomain() (domain.AgentPolicy, error) {
	out := domain.AgentPolicy{Name: p.Name, Agents: p.Spec.Agents, AllowedPeers: p.Spec.AllowedPeers, DefaultAction: domain.ActionBlock}
	if err := validateIdentities(p.Spec.Agents, p.Spec.AllowedPeers); err != nil {
		return out, err
	}
	if p.Spec.DefaultAction != "" {
		a, err := domain.ParseAction(p.Spec.DefaultAction)
		if err != nil {
			return out, err
		}
		out.DefaultAction = a
	}
	conv := ToolRulesToDomain
	out.Allow, out.Deny, out.RequireApproval = conv(p.Spec.Allow), conv(p.Spec.Deny), conv(p.Spec.RequireApproval)
	for _, c := range p.Spec.ToolClasses {
		out.ToolClasses = append(out.ToolClasses, domain.ToolClass{Server: c.Server, Tool: c.Tool, Class: domain.ToolClassName(c.Class), WritesTo: c.WritesTo,
			ProgramArguments: c.ProgramArguments})
	}
	out.FlowMode = domain.FlowApprove
	if f := p.Spec.Flow; f != nil {
		switch f.Mode {
		case "":
		case domain.FlowApprove, domain.FlowStrict, domain.FlowMonitor:
			out.FlowMode = f.Mode
		default:
			// The CRD enum refuses it too; config files and the CLI come here
			// without the API server, and Rego would hold nothing.
			return out, fmt.Errorf("flow.mode: %q is not approve, strict or monitor", f.Mode)
		}
		for i, e := range f.EgressDestinations {
			// A scoped entry that could be read two ways would allow
			// nothing at runtime; refuse it at load instead.
			if _, err := domain.ParseEgressDestination(e); err != nil {
				return out, fmt.Errorf("flow.egressDestinations[%d]: %w", i, err)
			}
		}
		out.EgressDestinations = f.EgressDestinations
		switch f.Match {
		case "", domain.FlowMatchTaint, domain.FlowMatchExplained:
		default:
			return out, fmt.Errorf("flow.match: %q is not taint or explained", f.Match)
		}
		out.FlowMatch, out.TrustedValues = f.Match, f.TrustedValues
		order, err := callOrder(f.CallOrder)
		if err != nil {
			return out, err
		}
		out.CallOrder = order
	}
	defs, err := approvedDefinitions(p.Spec.ApprovedDefinitions)
	if err != nil {
		return out, err
	}
	out.Definitions = defs
	for _, rs := range [][]domain.ToolRule{out.Allow, out.Deny, out.RequireApproval} {
		for _, r := range rs {
			for name, c := range r.Args {
				switch c.Explain {
				case "", domain.ArgExplainExempt, domain.ArgExplainRequired, domain.ArgExplainSourced:
				default:
					return out, fmt.Errorf("args.%s.explain: %q is not exempt, required or sourced", name, c.Explain)
				}
				if _, err := regexp.Compile(c.Pattern); err != nil {
					return out, fmt.Errorf("args.%s.pattern: %w", name, err)
				}
			}
		}
	}
	switch p.Spec.SessionSource {
	case "", domain.SessionSourceVerified, domain.SessionSourceClient:
		out.SessionSource = p.Spec.SessionSource
	default:
		return out, fmt.Errorf("spec.sessionSource: %q is not verified or client", p.Spec.SessionSource)
	}
	for i, k := range p.Spec.SessionKeys {
		if !domain.ValidSessionKeyName(k) {
			return out, fmt.Errorf("spec.sessionKeys[%d]: %q is not a key name (%s, at most 253 characters)", i, k, domain.SessionKeyNamePattern)
		}
	}
	out.SessionKeys = p.Spec.SessionKeys
	switch p.Spec.A2ABinding {
	case "", domain.A2ABindIdentity, domain.A2ABindSession:
		out.A2ABinding = p.Spec.A2ABinding
	default:
		return out, fmt.Errorf("spec.a2aBinding: %q is not identity or session", p.Spec.A2ABinding)
	}
	if a := p.Spec.A2A; a != nil {
		for i, d := range a.Delegates {
			if err := domain.ValidateTrustDomainPattern(d); err != nil {
				return out, fmt.Errorf("spec.a2a.delegates[%d]: %w", i, err)
			}
		}
		out.A2ADelegates, out.A2ARequireActorClaim = a.Delegates, a.RequireActorClaim
		if a.DelegateTTL != "" {
			var err error
			if out.A2ADelegateTTL, err = domain.ParseA2ADelegateTTL(a.DelegateTTL); err != nil {
				return out, fmt.Errorf("spec.a2a.delegateTTL: %w", err)
			}
		}
	}
	if c := p.Spec.Containment; c != nil {
		out.Containment = &domain.Containment{Enforce: c.Enforce}
	}
	out.RequireGrant = p.Spec.RequireGrant
	policy := p.Name
	if p.Namespace != "" {
		policy = p.Namespace + "/" + p.Name
	}
	for _, g := range p.Spec.Grants {
		// The id names the grant's counters: with the namespace in it,
		// same-name policies in two policy namespaces (ADR-0047) keep budgets
		// of their own, and a "/" in a grant name could make one id name two
		// grants.
		if strings.Contains(g.Name, "/") {
			return out, fmt.Errorf("grant %s: a grant name must not hold \"/\"", g.Name)
		}
		dg := domain.Grant{ID: policy + "/" + g.Name, Name: g.Name, Tools: conv(g.Tools), MaxCalls: g.MaxCalls,
			DataScopes: g.DataScopes, Session: g.Session, GrantedBy: "AgentPolicy " + policy}
		if p.Namespace != "" {
			dg.LegacyID = p.Name + "/" + g.Name
		}
		if g.TTL != "" {
			d, err := time.ParseDuration(g.TTL)
			if err != nil || d <= 0 {
				return out, fmt.Errorf("grant %s: invalid ttl %q", g.Name, g.TTL)
			}
			dg.TTL = d
		}
		out.Grants = append(out.Grants, dg)
	}
	return out, nil
}

// validateIdentities checks an AgentPolicy's identity patterns: at
// least one agent, and every agent and allowed peer a SPIFFE id or an id
// with a trailing glob (domain.ValidateSPIFFEPattern). Before, `agents: []`
// matched every identity and any string loaded.
func validateIdentities(agents, peers []string) error {
	if len(agents) == 0 {
		return fmt.Errorf("spec.agents: name at least one SPIFFE id or pattern (\"*\" for every agent)")
	}
	for i, a := range agents {
		if err := domain.ValidateSPIFFEPattern(a); err != nil {
			return fmt.Errorf("spec.agents[%d]: %w", i, err)
		}
	}
	for i, a := range peers {
		if err := domain.ValidateSPIFFEPattern(a); err != nil {
			return fmt.Errorf("spec.allowedPeers[%d]: %w", i, err)
		}
	}
	return nil
}

// ToolRulesToDomain converts API tool rules to the domain form.
func ToolRulesToDomain(rs []ToolRule) []domain.ToolRule {
	var o []domain.ToolRule
	for _, r := range rs {
		dr := domain.ToolRule{Server: r.Server, Tool: r.Tool, Args: map[string]domain.ArgConstraint{}}
		for k, c := range r.Args {
			dr.Args[k] = domain.ArgConstraint{Pattern: c.Pattern, Enum: c.Enum, MaxLength: c.MaxLength, Deny: c.Deny, Explain: c.Explain}
		}
		o = append(o, dr)
	}
	return o
}

// ToolRulesFromDomain converts domain tool rules to the API form.
func ToolRulesFromDomain(rs []domain.ToolRule) []ToolRule {
	var o []ToolRule
	for _, r := range rs {
		ar := ToolRule{Server: r.Server, Tool: r.Tool}
		if len(r.Args) > 0 {
			ar.Args = map[string]ArgConstraint{}
			for k, c := range r.Args {
				ar.Args[k] = ArgConstraint{Pattern: c.Pattern, Enum: c.Enum, MaxLength: c.MaxLength, Deny: c.Deny, Explain: c.Explain}
			}
		}
		o = append(o, ar)
	}
	return o
}

// globMeta are the characters the policy engine's globs give a meaning, but
// for "*".
const globMeta = `?[]{}\`

// callOrder converts the order rules (ADR-0096). An entry that would order
// nothing is refused here: at runtime it would hold no call and say nothing.
func callOrder(in []CallOrder) ([]domain.OrderRule, error) {
	var out []domain.OrderRule
	for i, c := range in {
		at := fmt.Sprintf("flow.callOrder[%d]", i)
		after, ok := oneTool(c.After)
		switch {
		case c.Tool == "" || c.After.Tool == "":
			return nil, fmt.Errorf("%s: tool and after.tool are required", at)
		case strings.ContainsAny(c.Server+c.Tool, globMeta):
			return nil, fmt.Errorf("%s: server and tool may use only * as a wildcard", at)
		case !ok:
			return nil, fmt.Errorf("%s.after: names one tool, without wildcards", at)
		case c.Tool == c.After.Tool:
			return nil, fmt.Errorf("%s: tool %q cannot wait for itself", at, c.Tool)
		}
		out = append(out, domain.OrderRule{Server: c.Server, Tool: c.Tool, After: after})
	}
	return out, nil
}

// oneTool converts a reference to one tool, and reports whether it is one: it
// has a name and no wildcard but a server "*".
func oneTool(r ToolRef) (domain.ToolRef, bool) {
	out := domain.ToolRef{Server: cmp.Or(r.Server, "*"), Tool: r.Tool}
	return out, r.Tool != "" && !strings.ContainsAny(r.Tool, globMeta+"*") && (out.Server == "*" || !strings.ContainsAny(out.Server, globMeta+"*"))
}

// approvedDefinitions converts the approved definitions (ADR-0083). A digest
// that can match nothing would hold every call, and one tool named by a
// wildcard would approve one tool's definition for another.
func approvedDefinitions(in []ApprovedDefinition) ([]domain.ToolDefinition, error) {
	var out []domain.ToolDefinition
	for i, d := range in {
		ref, ok := oneTool(d.ToolRef)
		if !ok || !domain.ValidDigest(d.Digest) {
			return nil, fmt.Errorf("approvedDefinitions[%d]: needs one tool, without wildcards, and a digest sha256:<64 hex>", i)
		}
		out = append(out, domain.ToolDefinition{ToolRef: ref, Digest: d.Digest})
	}
	return out, nil
}
