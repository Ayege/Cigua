package app

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

// settings returns the settings of rs, in order.
func settings(rs []ProtectionRisk) string {
	var s []string
	for _, r := range rs {
		s = append(s, r.Setting)
	}
	return strings.Join(s, ",")
}

func TestReviewAgentPolicy(t *testing.T) {
	base := domain.AgentPolicy{Name: "p", Agents: []string{"spiffe://acme/a"}, DefaultAction: domain.ActionBlock, FlowMode: domain.FlowApprove}
	with := func(f func(*domain.AgentPolicy)) domain.AgentPolicy {
		p := base
		f(&p)
		return p
	}
	for _, tc := range []struct {
		name string
		p    domain.AgentPolicy
		want string // settings, most severe first
		sev  domain.Severity
	}{
		{"default policy has no risk", base, "", domain.SeverityUnknown},
		{"strict flow and explained match are stricter, not risks", with(func(p *domain.AgentPolicy) {
			p.FlowMode, p.FlowMatch, p.RequireGrant = domain.FlowStrict, domain.FlowMatchExplained, true
		}), "", domain.SeverityUnknown},
		{"empty egress allowlist is the strict case", with(func(p *domain.AgentPolicy) { p.EgressDestinations = nil }), "", domain.SeverityUnknown},
		{"default allow", with(func(p *domain.AgentPolicy) { p.DefaultAction = domain.ActionAllow }), "spec.defaultAction", domain.SeverityHigh},
		{"default flag also allows", with(func(p *domain.AgentPolicy) { p.DefaultAction = domain.ActionFlag }), "spec.defaultAction", domain.SeverityHigh},
		{"allow */* without arguments", with(func(p *domain.AgentPolicy) { p.Allow = []domain.ToolRule{{Server: "*", Tool: ""}} }), "spec.allow", domain.SeverityHigh},
		{"allow */* with an argument constraint is not flagged", with(func(p *domain.AgentPolicy) {
			p.Allow = []domain.ToolRule{{Server: "*", Tool: "*", Args: map[string]domain.ArgConstraint{"to": {Enum: []string{"a"}}}}}
		}), "", domain.SeverityUnknown},
		{"flow monitor", with(func(p *domain.AgentPolicy) { p.FlowMode = domain.FlowMonitor }), "spec.flow.mode", domain.SeverityHigh},
		{"catch-all read class", with(func(p *domain.AgentPolicy) {
			p.ToolClasses = []domain.ToolClass{{Tool: "send", Class: domain.ClassEgress}, {Server: "*", Tool: "*", Class: domain.ClassRead}}
		}), "spec.toolClasses", domain.SeverityHigh},
		{"catch-all privileged class is not a risk", with(func(p *domain.AgentPolicy) {
			p.ToolClasses = []domain.ToolClass{{Tool: "*", Class: domain.ClassPrivileged}}
		}), "", domain.SeverityUnknown},
		{"whole server classed write", with(func(p *domain.AgentPolicy) {
			p.ToolClasses = []domain.ToolClass{{Server: "github", Tool: "*", Class: domain.ClassWrite}}
		}), "spec.toolClasses", domain.SeverityMedium},
		{"hosted tools classed read", with(func(p *domain.AgentPolicy) {
			p.ToolClasses = []domain.ToolClass{{Server: domain.HostedServer, Tool: "web_search", Class: domain.ClassRead}}
		}), "spec.toolClasses", domain.SeverityHigh},
		{"single-label egress entry", with(func(p *domain.AgentPolicy) {
			p.EgressDestinations = []string{"api.acme.example", "*.com", "10.0.0.1"}
		}), "spec.flow.egressDestinations", domain.SeverityMedium},
		{"client session source", with(func(p *domain.AgentPolicy) { p.SessionSource = domain.SessionSourceClient }), "spec.sessionSource", domain.SeverityMedium},
		{"verified session source is not a risk", with(func(p *domain.AgentPolicy) { p.SessionSource = domain.SessionSourceVerified }), "", domain.SeverityUnknown},
		{"any A2A peer", with(func(p *domain.AgentPolicy) { p.AllowedPeers = []string{"spiffe://acme/b", "*"} }), "spec.allowedPeers", domain.SeverityMedium},
		{"any trust domain as a peer (spiffe://*)", with(func(p *domain.AgentPolicy) { p.AllowedPeers = []string{"spiffe://*"} }), "spec.allowedPeers", domain.SeverityMedium},
		{"a trust-domain prefix as a peer", with(func(p *domain.AgentPolicy) { p.AllowedPeers = []string{"spiffe://acme*"} }), "spec.allowedPeers", domain.SeverityMedium},
		{"a whole trust domain as a peer is not a risk", with(func(p *domain.AgentPolicy) { p.AllowedPeers = []string{"spiffe://acme/*", "spiffe://acme/ns/b/*"} }), "", domain.SeverityUnknown},
		{"every identity of a trust domain as a delegate (B536)", with(func(p *domain.AgentPolicy) {
			p.A2ADelegates = []string{"spiffe://acme/ns/workers/*", "spiffe://acme/*"}
		}), "spec.a2a.delegates", domain.SeverityMedium},
		{"every namespace of a trust domain as a delegate (B536 audit)", with(func(p *domain.AgentPolicy) {
			p.A2ADelegates = []string{"spiffe://acme/ns/*"}
		}), "spec.a2a.delegates", domain.SeverityMedium},
		{"a namespace or an id as a delegate is not a risk", with(func(p *domain.AgentPolicy) {
			p.A2ADelegates = []string{"spiffe://acme/ns/workers/*", "spiffe://acme/ns/b/sa/bot", "spiffe://acme/ns/work*"}
		}), "", domain.SeverityUnknown},
		{"any identity as a delegate, as a policy built by hand has it", with(func(p *domain.AgentPolicy) { p.A2ADelegates = []string{"*"} }), "spec.a2a.delegates", domain.SeverityMedium},
		{"approval tool without a class (B40)", with(func(p *domain.AgentPolicy) {
			p.RequireApproval = []domain.ToolRule{{Server: "bank", Tool: "pay"}, {Server: "bank", Tool: "refund"}}
			p.ToolClasses = []domain.ToolClass{{Server: "bank", Tool: "pay", Class: domain.ClassPrivileged}}
		}), "spec.requireApproval", domain.SeverityLow},
		{"containment in detect mode", with(func(p *domain.AgentPolicy) { p.Containment = &domain.Containment{} }), "spec.containment.enforce", domain.SeverityMedium},
		{"enforced containment is not a risk", with(func(p *domain.AgentPolicy) { p.Containment = &domain.Containment{Enforce: true} }), "", domain.SeverityUnknown},
		{"most severe first", with(func(p *domain.AgentPolicy) {
			p.SessionSource, p.FlowMode = domain.SessionSourceClient, domain.FlowMonitor
		}), "spec.flow.mode,spec.sessionSource", domain.SeverityHigh},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ReviewAgentPolicy(tc.p)
			if settings(got) != tc.want {
				t.Fatalf("settings = %q, want %q (%+v)", settings(got), tc.want, got)
			}
			if MostSevere(got) != tc.sev {
				t.Fatalf("most severe = %v, want %v", MostSevere(got), tc.sev)
			}
			for _, r := range got {
				if r.Message == "" || r.Fix == "" {
					t.Fatalf("risk without message or fix: %+v", r)
				}
			}
		})
	}
}

func TestReviewAgentPolicyNamesTheSetting(t *testing.T) {
	got := ReviewAgentPolicy(domain.AgentPolicy{DefaultAction: domain.ActionBlock, EgressDestinations: []string{"*.com"}, RequireApproval: []domain.ToolRule{{Server: "bank", Tool: "pay"}}})
	msgs := ""
	for _, r := range got {
		msgs += r.Message + "\n"
	}
	for _, want := range []string{"every host ending in .com", "approval tool bank/pay has no toolClasses entry"} {
		if !strings.Contains(msgs, want) {
			t.Errorf("messages lack %q:\n%s", want, msgs)
		}
	}
}

func TestReviewProfile(t *testing.T) {
	strict := domain.DefaultProfile()
	strict.Session.Enabled = true
	strict.Multimodal.Unresolved = domain.ActionBlock
	if got := ReviewProfile(strict); len(got) != 0 {
		t.Fatalf("strict profile: %+v", got)
	}
	// The default profile: chat fails open by design, which is not a risk;
	// session assessment off and unreadable media flagged are low.
	if got := settings(ReviewProfile(domain.DefaultProfile())); got != "spec.multimodal.unresolved,spec.session.enabled" {
		t.Fatalf("default profile: %q", got)
	}
	weak := strict
	weak.FailureModes = map[domain.Direction]domain.FailureMode{domain.DirectionToolCall: domain.FailOpen, domain.DirectionPrompt: domain.FailOpen}
	weak.Streaming = domain.StreamingPolicy{Mode: domain.StreamWindowed}
	weak.Multimodal.Unresolved = domain.ActionAllow // allow is raised to flag, never passed silently
	got := ReviewProfile(weak)
	if s := settings(got); s != "spec.failureModes.TOOL_CALL,spec.streaming.mode,spec.multimodal.unresolved" {
		t.Fatalf("weak profile: %q", s)
	}
	if !strings.Contains(got[0].Message, "tool calls pass uninspected") || got[0].Severity != domain.SeverityHigh {
		t.Fatalf("failure mode risk: %+v", got[0])
	}
}

func TestReviewRoute(t *testing.T) {
	safe := domain.GatewayRoute{Name: "r", Profile: "strict", RequestsPerMinute: 60}
	if got := ReviewRoute(safe, RouteFacts{ProfileLoaded: true}); len(got) != 0 {
		t.Fatalf("safe route: %+v", got)
	}
	weak := domain.GatewayRoute{Name: "r", Profile: "gone", FailureMode: "open", Protocols: []string{"LLM_CHAT", "mcp"}}
	got := ReviewRoute(weak, RouteFacts{NotDeployed: 2, Disabled: 1})
	want := "spec.failureMode,spec.profile,spec.mcpAuth,plugins,spec.requestsPerMinute,spec.detections"
	if settings(got) != want {
		t.Fatalf("settings = %q, want %q", settings(got), want)
	}
	msgs := ""
	for _, r := range got {
		msgs += r.Message + "\n"
	}
	for _, m := range []string{"fails open", "profile gone is not loaded", "MCP without OAuth (mcpAuth)", "2 measured detections have no ready plugin", "no rate or token limit", "1 detection is disabled"} {
		if !strings.Contains(msgs, m) {
			t.Errorf("messages lack %q:\n%s", m, msgs)
		}
	}
	mcp := domain.GatewayRoute{Protocols: []string{"MCP"}, MCPAuth: true, TokensPerMinute: 1000}
	if got := ReviewRoute(mcp, RouteFacts{ProfileLoaded: true}); len(got) != 0 {
		t.Fatalf("MCP route with OAuth: %+v", got)
	}
}

func TestProtectionFindings(t *testing.T) {
	fs := ProtectionFindings("AgentPolicy", "payments", ReviewAgentPolicy(domain.AgentPolicy{DefaultAction: domain.ActionBlock, FlowMode: domain.FlowMonitor}))
	if len(fs) != 1 {
		t.Fatalf("findings: %+v", fs)
	}
	f := fs[0]
	if f.DetectionID != IDWeakProtection || f.Severity != domain.SeverityHigh || f.Category != domain.CategoryPosture ||
		f.Resource.Kind != "AgentPolicy" || f.Resource.Name != "payments" || f.Attributes["setting"] != "spec.flow.mode" ||
		!strings.HasPrefix(f.Message, "AgentPolicy payments: flow control only reports") || f.Remediation == "" {
		t.Fatalf("finding: %+v", f)
	}
	r := UnloadableRisk(errors.New("flow.mode: \"x\" is not approve, strict or monitor"))
	if r.Severity != domain.SeverityHigh || !strings.Contains(r.Message, "does not load: flow.mode") {
		t.Fatalf("unloadable: %+v", r)
	}
}

func TestReviewConfig(t *testing.T) {
	strict := domain.DefaultProfile()
	strict.Name, strict.Session.Enabled, strict.Multimodal.Unresolved = "strict", true, domain.ActionBlock
	c := ProtectionConfig{
		Agents:     []domain.AgentPolicy{{Name: "a", DefaultAction: domain.ActionBlock, SessionSource: domain.SessionSourceClient}},
		Routes:     []domain.GatewayRoute{{Name: "on-strict", Profile: "strict", RequestsPerMinute: 1}, {Name: "on-default", RequestsPerMinute: 1}},
		Profiles:   []domain.Profile{strict},
		Unloadable: []UnloadableObject{{Kind: "AgentPolicy", Name: "bad", Err: errors.New("spec.agents: name at least one")}},
	}
	var got []string
	for _, f := range ReviewConfig(c) {
		got = append(got, f.Resource.Kind+"/"+f.Resource.Name+" "+f.Attributes["setting"])
	}
	// The route on the built-in default profile brings that profile's
	// review; the loaded strict profile has none.
	want := "AgentPolicy/bad spec,AgentPolicy/a spec.sessionSource,SecurityProfile/default spec.multimodal.unresolved,SecurityProfile/default spec.session.enabled"
	if strings.Join(got, ",") != want {
		t.Fatalf("findings:\n got %s\nwant %s", strings.Join(got, ","), want)
	}
	if !ProfileLoaded("", nil) || !ProfileLoaded("default", nil) || ProfileLoaded("gone", nil) || BuiltinProfile("default", map[string]bool{"default": true}) {
		t.Fatal("profile resolution")
	}
}

// B504: a rule whose threshold is below the lowest score every detector of
// its id reports never fires; the review says so. A detector that reports
// every score, one that lowers its floor to the guard's report_floor, and an
// id nothing serves are not flagged.
func TestReviewThresholdsBelowWhatDetectorsReport(t *testing.T) {
	rule := func(th float64, on bool) domain.DetectionRule {
		return domain.DetectionRule{Enabled: on, Threshold: th}
	}
	p := domain.Profile{Name: "p", Detections: map[domain.DetectionID]domain.DetectionRule{
		"CG-A-001": rule(0.3, true),  // below the only detector's floor: flagged
		"CG-B-001": rule(0.3, true),  // a second detector reports everything: fine
		"CG-C-001": rule(0.3, true),  // nothing serves it: not this review's business
		"CG-D-001": rule(0.3, false), // off
		"CG-E-001": rule(0.6, true),  // above the floor
		"CG-F-001": rule(0.4, true),  // two detectors, both above it: flagged at the lower floor
		"CG-G-001": rule(0.6, true),  // above the default floor, below the only detector's stated one: flagged
	}}
	src := []CoverageSource{
		{Name: "fixed", IDs: []domain.DetectionID{"CG-A-001", "CG-B-001", "CG-D-001", "CG-E-001", "CG-F-001"}, ReportsFrom: 0.5},
		{Name: "all", IDs: []domain.DetectionID{"CG-B-001"}},
		{Name: "fixed2", IDs: []domain.DetectionID{"CG-F-001"}, ReportsFrom: 0.45},
		{Name: "high", IDs: []domain.DetectionID{"CG-G-001"}, ReportsFrom: 0.7},
	}
	var got []string
	for _, r := range ReviewThresholds(p, src) {
		got = append(got, r.Setting+" "+r.Severity.String())
	}
	want := []string{"spec.detections[CG-A-001].threshold medium", "spec.detections[CG-F-001].threshold medium", "spec.detections[CG-G-001].threshold medium"}
	if !slices.Equal(got, want) {
		t.Fatalf("risks = %v, want %v", got, want)
	}
	if risks := ReviewThresholds(p, nil); len(risks) != 0 {
		t.Fatalf("with no detectors known: %v", risks)
	}
	// The whole-configuration review carries it as CG-POS-028 findings.
	fs := ReviewConfig(ProtectionConfig{Profiles: []domain.Profile{p}, Sources: src})
	n := 0
	for _, f := range fs {
		if f.Attributes["setting"] == "spec.detections[CG-A-001].threshold" && f.DetectionID == IDWeakProtection {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("the review has %d findings for the threshold, want 1: %v", n, fs)
	}
}
