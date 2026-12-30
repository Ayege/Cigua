package v1alpha1

import (
	"cmp"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/core/domain"
)

func TestSecurityProfileMultimodal(t *testing.T) {
	p := &SecurityProfile{Spec: SecurityProfileSpec{
		AllowedRenderDomains: []string{"corp.example"},
		Multimodal:           &MultimodalSpec{MaxBytes: 1 << 20, MaxPages: 5, TimeoutMS: 2500, Unresolved: "block"},
	}}
	d, err := p.ToDomain()
	if err != nil {
		t.Fatal(err)
	}
	m := d.Multimodal
	if m.Limits.MaxBytes != 1<<20 || m.Limits.MaxPages != 5 || m.Limits.Timeout != 2500*time.Millisecond ||
		m.Unresolved != domain.ActionBlock || d.AllowedRenderDomains[0] != "corp.example" {
		t.Fatalf("converted: %+v", d)
	}
	p.Spec.Multimodal.Unresolved = "allow"
	if _, err := p.ToDomain(); err == nil {
		t.Fatal("unresolved: allow must be rejected")
	}
	p.Spec.Multimodal = nil
	if d, err := p.ToDomain(); err != nil || d.Multimodal.UnresolvedAction(domain.DirectionPrompt) != domain.ActionFlag {
		t.Fatalf("default: %v %+v", err, d.Multimodal)
	}
}

func TestSecurityProfileMinDetectors(t *testing.T) {
	p := &SecurityProfile{Spec: SecurityProfileSpec{Detections: []DetectionRule{{ID: "CG-PI-001", Threshold: "0.3", MinDetectors: 2}}}}
	d, err := p.ToDomain()
	if err != nil {
		t.Fatal(err)
	}
	if r := d.Rule("CG-PI-001"); r.MinDetectors != 2 || r.Threshold != 0.3 {
		t.Fatalf("rule = %+v", r)
	}
	p.Spec.Detections[0].MinDetectors = -1
	if _, err := p.ToDomain(); err == nil {
		t.Fatal("negative minDetectors accepted")
	}
}

// A rule's severity is the one the file gate counts its id at when it is
// higher than the scanner's. It
// reaches the domain rule, and a name that is no severity is refused.
func TestSecurityProfileDetectionSeverity(t *testing.T) {
	p := &SecurityProfile{Spec: SecurityProfileSpec{Detections: []DetectionRule{{ID: "CG-SC-011", Severity: "medium"}, {ID: "CG-SC-010"}}}}
	d, err := p.ToDomain()
	if err != nil {
		t.Fatal(err)
	}
	if got := d.Rule("CG-SC-011").Severity; got != domain.SeverityMedium {
		t.Errorf("severity %v", got)
	}
	if got := d.Rule("CG-SC-010").Severity; got != domain.SeverityUnknown {
		t.Errorf("a rule without one has %v", got)
	}
	for _, bad := range []string{"urgent", "unknown", "Medium "} {
		p.Spec.Detections[0].Severity = bad
		if _, err := p.ToDomain(); err == nil {
			t.Errorf("severity %q accepted", bad)
		}
	}
}

// Detector auto reaches the domain rule; any other value, or auto
// with a quorum above one, is refused as the CRD refuses it.
func TestSecurityProfileDetectorAuto(t *testing.T) {
	for name, tc := range map[string]struct {
		rule DetectionRule
		ok   bool
	}{
		"auto":                   {DetectionRule{ID: "CG-PI-001", Detector: "auto"}, true},
		"auto with minDetectors": {DetectionRule{ID: "CG-PI-001", Detector: "auto", MinDetectors: 1}, true},
		"auto with a quorum":     {DetectionRule{ID: "CG-PI-001", Detector: "auto", MinDetectors: 2}, false},
		"a plugin name":          {DetectionRule{ID: "CG-PI-001", Detector: "coraza-crs"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			d, err := (&SecurityProfile{Spec: SecurityProfileSpec{Detections: []DetectionRule{tc.rule}}}).ToDomain()
			if (err == nil) != tc.ok {
				t.Fatalf("err = %v, want ok %v", err, tc.ok)
			}
			if tc.ok && d.Rule("CG-PI-001").Detector != domain.DetectorAuto {
				t.Fatalf("rule = %+v", d.Rule("CG-PI-001"))
			}
		})
	}
}

// A failure mode under a key that is not one of the four directions,
// such as a lower-case "prompt", was kept and never read, so the direction
// kept its default (open for chat) while the profile read as fail-closed.
// Keys and values are refused unless they are spelled as the CRD names them.
func TestSecurityProfileFailureModes(t *testing.T) {
	p := &SecurityProfile{Spec: SecurityProfileSpec{FailureModes: map[string]string{"PROMPT": "closed", "TOOL_CALL": "open"}}}
	d, err := p.ToDomain()
	if err != nil {
		t.Fatal(err)
	}
	if d.FailureMode(domain.DirectionPrompt) != domain.FailClosed || d.FailureMode(domain.DirectionToolCall) != domain.FailOpen ||
		d.FailureMode(domain.DirectionResponse) != domain.FailOpen || d.FailureMode(domain.DirectionToolResult) != domain.FailClosed {
		t.Fatalf("failure modes: %v", d.FailureModes)
	}
	for _, c := range []struct {
		modes map[string]string
		want  string // in the error
	}{
		{map[string]string{"prompt": "closed"}, `failureModes: unknown direction "prompt"`},
		{map[string]string{"PROMPT": "closed", "Response": "closed"}, `unknown direction "Response"`},
		{map[string]string{"TOOLCALL": "closed"}, `unknown direction "TOOLCALL"`},
		{map[string]string{"": "closed"}, `unknown direction ""`},
		{map[string]string{"PROMPT": "Closed"}, `failureModes.PROMPT: "Closed" must be open or closed`},
		{map[string]string{"RESPONSE": "fail-closed"}, `failureModes.RESPONSE: "fail-closed" must be open or closed`},
		{map[string]string{"TOOL_RESULT": ""}, `failureModes.TOOL_RESULT: "" must be open or closed`},
	} {
		p := &SecurityProfile{Spec: SecurityProfileSpec{FailureModes: c.modes}}
		if _, err := p.ToDomain(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: err %v, want one containing %q", c.modes, err, c.want)
		}
	}
}

func TestSecurityProfileStreaming(t *testing.T) {
	p := &SecurityProfile{Spec: SecurityProfileSpec{Streaming: &StreamingSpec{Mode: "windowed", WindowBytes: 2048}}}
	d, err := p.ToDomain()
	if err != nil {
		t.Fatal(err)
	}
	if !d.Streaming.Windowed() || d.Streaming.Window() != 2048 {
		t.Fatalf("streaming = %+v", d.Streaming)
	}
	if d, _ := (&SecurityProfile{}).ToDomain(); d.Streaming.Windowed() || d.Streaming.Window() != 1024 {
		t.Fatalf("default streaming = %+v", d.Streaming)
	}
	p.Spec.Streaming.Mode = "chunked"
	if _, err := p.ToDomain(); err == nil {
		t.Fatal("unknown streaming mode accepted")
	}
}

func TestSecurityProfileSession(t *testing.T) {
	p := &SecurityProfile{Spec: SecurityProfileSpec{Session: &SessionSpec{Enabled: true, Floor: "0.3", MinTurns: 4, Window: 8,
		MinRise: "0.15", MaxBlocks: 2, BlockWindowSeconds: 300, TTLSeconds: 900}}}
	d, err := p.ToDomain()
	if err != nil {
		t.Fatal(err)
	}
	s := d.Session
	if !s.Enabled || s.Floor != 0.3 || s.MinTurns != 4 || s.Window != 8 || s.MinRise != 0.15 || s.MaxBlocks != 2 ||
		s.BlockWindow != 5*time.Minute || s.TTL != 15*time.Minute {
		t.Fatalf("session = %+v", s)
	}
	if d, _ := (&SecurityProfile{}).ToDomain(); d.Session.Enabled {
		t.Fatal("session assessment must be off by default")
	}
	for _, bad := range []SessionSpec{{Floor: "1.5"}, {MinRise: "x"}, {Window: 17}, {MinTurns: 5, Window: 4}, {MaxBlocks: -1}} {
		p.Spec.Session = &bad
		if _, err := p.ToDomain(); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

// spec.detectors.source (ADR-0079): unset and any run every detector,
// admitted refuses the others. Any other value is refused by the
// conversion, as the CRD's enum refuses it at the API server, so a profile
// read from a file never runs as any by mistake.
func TestSecurityProfileDetectorSource(t *testing.T) {
	if d, err := (&SecurityProfile{}).ToDomain(); err != nil || d.AdmittedOnly() {
		t.Fatalf("no detectors field: %q, %v", d.DetectorSource, err)
	}
	for in, want := range map[string]domain.DetectorSource{"": domain.DetectorSourceAny, "any": domain.DetectorSourceAny, "admitted": domain.DetectorSourceAdmitted} {
		d, err := (&SecurityProfile{Spec: SecurityProfileSpec{Detectors: &DetectorsSpec{Source: in}}}).ToDomain()
		if err != nil || d.DetectorSource != want || d.AdmittedOnly() != (want == domain.DetectorSourceAdmitted) {
			t.Errorf("source %q: %q, %v, want %q", in, d.DetectorSource, err, want)
		}
	}
	for _, bad := range []string{"Admitted", "admitted ", "reference", "none", "all"} {
		if d, err := (&SecurityProfile{Spec: SecurityProfileSpec{Detectors: &DetectorsSpec{Source: bad}}}).ToDomain(); err == nil {
			t.Errorf("source %q accepted as %q", bad, d.DetectorSource)
		}
	}
	// The API server's enum lists exactly the values the conversion takes.
	enum, _ := child(child(crdSpec(t, "cigua.dev_securityprofiles.yaml"), "detectors"), "source")["enum"].([]any)
	if !reflect.DeepEqual(enum, []any{"any", "admitted"}) {
		t.Errorf("CRD enum %v, want [any admitted]", enum)
	}
}

// ADR-0038: files written for v1alpha1 still load; other versions do not.
func TestLoadAcceptsDeprecatedVersion(t *testing.T) {
	dir := t.TempDir()
	write := func(name, version string) string {
		p := filepath.Join(dir, name)
		doc := "apiVersion: cigua.dev/" + version + "\nkind: SecurityProfile\nmetadata: {name: p}\nspec: {defaultAction: block}\n"
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, v := range []string{"v1beta1", "v1alpha1"} {
		if _, err := LoadProfile(write(v+".yaml", v)); err != nil {
			t.Fatalf("%s: %v", v, err)
		}
	}
	if _, err := LoadProfile(write("v2.yaml", "v2")); err == nil {
		t.Fatal("unknown version accepted")
	}
	if GroupVersion.Version != "v1beta1" || !Accepted("cigua.dev/v1alpha1") || Accepted("cigua.dev/v1") {
		t.Fatal("versions")
	}
}

// A cigua.dev document with an unknown version or a misspelled kind must not
// be skipped: the policy in it would silently not apply.
func TestLoadDirRefusesUnknownCiguaDocuments(t *testing.T) {
	load := func(doc string) (*Bundle, error) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "a.yaml"), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		return LoadDir(dir)
	}
	profile := "kind: SecurityProfile\nmetadata: {name: p}\nspec: {defaultAction: block}\n"
	for name, doc := range map[string]string{
		"future version":  "apiVersion: cigua.dev/v1beta2\n" + profile,
		"no version":      "apiVersion: cigua.dev\n" + profile,
		"misspelled kind": "apiVersion: cigua.dev/v1beta1\nkind: SecurityProfle\nmetadata: {name: p}\n",
	} {
		if b, err := load(doc); err == nil {
			t.Errorf("%s: loaded without error (profiles=%d)", name, len(b.Profiles))
		}
	}
	// Other groups and run-time kinds may share the directory.
	ok := "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: d}\n---\n" +
		"apiVersion: cigua.dev/v1beta1\nkind: AIAsset\nmetadata: {name: a}\n---\n" +
		"apiVersion: cigua.dev/v1alpha1\n" + profile
	b, err := load(ok)
	if err != nil || len(b.Profiles) != 1 {
		t.Fatalf("mixed directory: profiles=%v err=%v", b, err)
	}
}

// Spec.profile is never applied, so a policy that sets it still
// loads, and the loader names the file, the policy and the field in a
// warning (ADR-0066) instead of letting the field look like protection.
func TestAgentPolicyProfileIsDeprecated(t *testing.T) {
	dir := t.TempDir()
	doc := "apiVersion: cigua.dev/v1beta1\nkind: AgentPolicy\nmetadata: {name: with}\nspec: {agents: [\"*\"], profile: strict}\n---\n" +
		"apiVersion: cigua.dev/v1beta1\nkind: AgentPolicy\nmetadata: {name: without}\nspec: {agents: [\"*\"]}\n"
	file := filepath.Join(dir, "a.yaml")
	if err := os.WriteFile(file, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := LoadDir(dir)
	if err != nil || len(b.AgentPolicies) != 2 {
		t.Fatalf("load: %v (%d policies)", err, len(b.AgentPolicies))
	}
	if len(b.Warnings) != 1 {
		t.Fatalf("want one warning, got %q", b.Warnings)
	}
	for _, part := range []string{file + " (document 1)", "AgentPolicy with", `spec.profile "strict"`, "never applied", "B307"} {
		if !strings.Contains(b.Warnings[0], part) {
			t.Errorf("warning %q lacks %q", b.Warnings[0], part)
		}
	}
	for _, p := range b.AgentPolicies {
		if _, err := p.ToDomain(); err != nil {
			t.Errorf("%s: %v", p.Name, err)
		}
	}
	if w := b.AgentPolicies[1].Warnings(); w != nil {
		t.Errorf("a policy without the field warns: %q", w)
	}
}

// Every kind in the scheme is either loaded by the bundle or listed as
// unbundled, so a new CRD cannot become an "unknown kind" by accident.
func TestBundleKnowsEveryKind(t *testing.T) {
	s := runtime.NewScheme()
	if err := AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	for kind := range s.KnownTypes(GroupVersion) {
		if strings.HasSuffix(kind, "List") || strings.HasSuffix(kind, "Options") || kind == "WatchEvent" {
			continue
		}
		b := &Bundle{Profiles: map[string]*SecurityProfile{}}
		err := b.add([]byte("apiVersion: " + GroupVersion.String() + "\nkind: " + kind + "\nmetadata: {name: x}\n"))
		if err != nil && strings.Contains(err.Error(), "unknown kind") {
			t.Errorf("%s is in the scheme but the bundle calls it unknown", kind)
		}
	}
}

// A mistyped flow mode is refused at load, not run as "hold nothing".
func TestAgentPolicyFlowModeIsValidated(t *testing.T) {
	p := &AgentPolicy{Spec: AgentPolicySpec{Agents: []string{"*"}, Flow: &FlowControl{Mode: "block"}}}
	if _, err := p.ToDomain(); err == nil || !strings.Contains(err.Error(), "flow.mode") {
		t.Fatalf("mode block: want a flow.mode error, got %v", err)
	}
	for mode, want := range map[string]string{"": domain.FlowApprove, "approve": domain.FlowApprove, "strict": domain.FlowStrict, "monitor": domain.FlowMonitor} {
		p.Spec.Flow.Mode = mode
		d, err := p.ToDomain()
		if err != nil || d.FlowMode != want {
			t.Fatalf("mode %q: got %q, %v; want %q", mode, d.FlowMode, err, want)
		}
	}
}

func TestAgentPolicyArgExplainIsValidated(t *testing.T) {
	for explain, ok := range map[string]bool{"": true, "exempt": true, "required": true, "sourced": true, "listed": false, "Sourced": false} {
		p := &AgentPolicy{Spec: AgentPolicySpec{Agents: []string{"*"}, Allow: []ToolRule{{Tool: "share_file", Args: map[string]ArgConstraint{"file_id": {Explain: explain}}}}}}
		d, err := p.ToDomain()
		if ok != (err == nil) {
			t.Fatalf("explain %q: error %v, want accepted=%v", explain, err, ok)
		}
		if ok && d.Allow[0].Args["file_id"].Explain != explain {
			t.Fatalf("explain %q: loaded as %q", explain, d.Allow[0].Args["file_id"].Explain)
		}
	}
}

// ADR-0044: sessionSource and sessionKeys load into the domain policy. A
// mistyped source, or a key name that is no Secret key (or names a dot file
// of a mounted Secret), is refused at load: config files reach the guard
// without the API server.
func TestAgentPolicySessionIdentity(t *testing.T) {
	p := &AgentPolicy{Spec: AgentPolicySpec{Agents: []string{"*"}, SessionSource: "client", SessionKeys: []string{"hook-2026", "k_1.v2"}}}
	d, err := p.ToDomain()
	if err != nil || d.SessionSource != domain.SessionSourceClient || strings.Join(d.SessionKeys, ",") != "hook-2026,k_1.v2" {
		t.Fatalf("got %q %v, %v", d.SessionSource, d.SessionKeys, err)
	}
	for _, src := range []string{"", "verified"} {
		p.Spec.SessionSource = src
		if d, err := p.ToDomain(); err != nil || d.SessionSource != src {
			t.Fatalf("source %q: %q %v", src, d.SessionSource, err)
		}
	}
	for _, bad := range []AgentPolicySpec{
		{SessionSource: "header"},
		{SessionKeys: []string{"..data"}},
		{SessionKeys: []string{".hidden"}},
		{SessionKeys: []string{"a/b"}},
		{SessionKeys: []string{""}},
		{SessionKeys: []string{strings.Repeat("k", 254)}},
	} {
		bad.Agents = []string{"*"}
		p := &AgentPolicy{Spec: bad}
		if _, err := p.ToDomain(); err == nil || !strings.Contains(err.Error(), "spec.session") {
			t.Errorf("%+v: want a spec.session* error, got %v", bad, err)
		}
	}
}

// A2aBinding loads into the domain policy; another value is refused
// at load, as the CRD enum refuses it.
func TestAgentPolicyA2ABinding(t *testing.T) {
	for _, v := range []string{"", domain.A2ABindIdentity, domain.A2ABindSession} {
		p := &AgentPolicy{Spec: AgentPolicySpec{Agents: []string{"*"}, A2ABinding: v}}
		if d, err := p.ToDomain(); err != nil || d.A2ABinding != v {
			t.Fatalf("%q: %q %v", v, d.A2ABinding, err)
		}
	}
	p := &AgentPolicy{Spec: AgentPolicySpec{Agents: []string{"*"}, A2ABinding: "Session"}}
	if _, err := p.ToDomain(); err == nil || !strings.Contains(err.Error(), "spec.a2aBinding") {
		t.Fatalf("want a spec.a2aBinding error, got %v", err)
	}
}

// ADR-0048 amendment 3: a2a.delegates loads into the domain policy; a
// pattern beyond one trust domain or not a SPIFFE pattern is refused.
func TestAgentPolicyA2ADelegates(t *testing.T) {
	ok := []string{"spiffe://acme.dev/ns/workers/*", "spiffe://acme.dev/ns/billing/sa/bot"}
	p := &AgentPolicy{Spec: AgentPolicySpec{Agents: []string{"*"}, A2A: &A2APolicy{Delegates: ok}}}
	if d, err := p.ToDomain(); err != nil || !slices.Equal(d.A2ADelegates, ok) {
		t.Fatalf("delegates %v, %v", d.A2ADelegates, err)
	}
	if d, err := (&AgentPolicy{Spec: AgentPolicySpec{Agents: []string{"*"}}}).ToDomain(); err != nil || d.A2ADelegates != nil {
		t.Fatalf("no a2a: delegates %v, %v", d.A2ADelegates, err)
	}
	for _, bad := range []string{"*", "spiffe://*", "spiffe://acme*", "spiffe://acme.dev/[ab]", ""} {
		p := &AgentPolicy{Spec: AgentPolicySpec{Agents: []string{"*"}, A2A: &A2APolicy{Delegates: []string{ok[0], bad}}}}
		if _, err := p.ToDomain(); err == nil || !strings.Contains(err.Error(), "spec.a2a.delegates[1]") {
			t.Errorf("%q: want a spec.a2a.delegates[1] error, got %v", bad, err)
		}
	}
}

// ADR-0048 amendment 5: a2a.delegateTTL and requireActorClaim load into the
// domain policy; unset is no limit, and a TTL out of bounds is refused.
func TestAgentPolicyA2ADelegateLimits(t *testing.T) {
	load := func(ttl string, claim bool) (domain.AgentPolicy, error) {
		return (&AgentPolicy{Spec: AgentPolicySpec{Agents: []string{"*"}, A2A: &A2APolicy{DelegateTTL: ttl, RequireActorClaim: claim}}}).ToDomain()
	}
	if d, err := load("", false); err != nil || d.A2ADelegateTTL != 0 || d.A2ARequireActorClaim {
		t.Fatalf("unset: %+v %v", d, err)
	}
	if d, err := load("1h30m", true); err != nil || d.A2ADelegateTTL != 90*time.Minute || !d.A2ARequireActorClaim {
		t.Fatalf("set: %v %v %v", d.A2ADelegateTTL, d.A2ARequireActorClaim, err)
	}
	if _, err := load("-1h", false); err == nil || !strings.Contains(err.Error(), "spec.a2a.delegateTTL") {
		t.Fatalf("want a spec.a2a.delegateTTL error, got %v", err)
	}
}

// A scoped egress entry that could be read two ways is refused at
// load; plain host entries load as before.
func TestAgentPolicyEgressDestinationsAreValidated(t *testing.T) {
	p := &AgentPolicy{Spec: AgentPolicySpec{Agents: []string{"*"}, Flow: &FlowControl{
		EgressDestinations: []string{"*.corp.example", "huggingface.co/acme/", "api.example.com/v1/files?tenant=acme"}}}}
	d, err := p.ToDomain()
	if err != nil || len(d.EgressDestinations) != 3 {
		t.Fatalf("valid entries: %+v, %v", d.EgressDestinations, err)
	}
	for _, bad := range []string{"https://huggingface.co/acme", "huggingface.co/acme/../x", "huggingface.co/ac%6De", "api.example.com/v1?tenant"} {
		p.Spec.Flow.EgressDestinations = []string{"ok.example", bad}
		if _, err := p.ToDomain(); err == nil || !strings.Contains(err.Error(), "flow.egressDestinations[1]") {
			t.Errorf("%q: want a flow.egressDestinations[1] error, got %v", bad, err)
		}
	}
}

// An argument pattern that does not compile on its own is refused at
// load; Rego anchors it, and wrapping an invalid pattern could change it.
func TestAgentPolicyArgPatternMustCompile(t *testing.T) {
	p := &AgentPolicy{Spec: AgentPolicySpec{Agents: []string{"*"}, Allow: []ToolRule{{Server: "*", Tool: "lookup", Args: map[string]ArgConstraint{"id": {Pattern: "a)|(?:.*"}}}}}}
	if _, err := p.ToDomain(); err == nil || !strings.Contains(err.Error(), "args.id.pattern") {
		t.Fatalf("want an args.id.pattern error, got %v", err)
	}
	p.Spec.Allow[0].Args["id"] = ArgConstraint{Pattern: "[0-9]+"}
	if _, err := p.ToDomain(); err != nil {
		t.Fatal(err)
	}
}

// Agents and allowedPeers are SPIFFE ids, or ids with a trailing
// glob, and an AgentPolicy must name at least one agent. Before, `agents:
// []` loaded and matched every identity, and any string loaded.
func TestAgentPolicyIdentitiesAreValidated(t *testing.T) {
	ok := []string{"spiffe://acme.dev/ns/support/*", "spiffe://acme.dev/ns/billing/sa/bot", "*"}
	p := &AgentPolicy{Spec: AgentPolicySpec{Agents: ok, AllowedPeers: ok}}
	if _, err := p.ToDomain(); err != nil {
		t.Fatalf("valid identities refused: %v", err)
	}
	for name, c := range map[string]struct {
		agents, peers []string
		want          string
	}{
		"no agents":            {nil, nil, "spec.agents"},
		"empty agents":         {[]string{}, nil, "spec.agents"},
		"empty pattern":        {[]string{""}, nil, "spec.agents[0]"},
		"upper-case domain":    {[]string{"spiffe://ACME.dev/a"}, nil, "spec.agents[0]"},
		"dot segment":          {[]string{"spiffe://acme.dev/ns/../a"}, nil, "spec.agents[0]"},
		"trailing slash":       {[]string{"spiffe://acme.dev/a/"}, nil, "spec.agents[0]"},
		"percent-encoding":     {[]string{"spiffe://acme.dev/a%2Fb"}, nil, "spec.agents[0]"},
		"glob in the middle":   {[]string{"spiffe://acme.dev/ns/*/sa/bot"}, nil, "spec.agents[0]"},
		"not a spiffe id":      {[]string{"bot"}, nil, "spec.agents[0]"},
		"second agent invalid": {[]string{"spiffe://acme.dev/a", "spiffe://acme.dev/a?x"}, nil, "spec.agents[1]"},
		"peer invalid":         {ok, []string{"spiffe://acme.dev/[ab]"}, "spec.allowedPeers[0]"},
		"peer empty":           {ok, []string{""}, "spec.allowedPeers[0]"},
	} {
		p := &AgentPolicy{Spec: AgentPolicySpec{Agents: c.agents, AllowedPeers: c.peers}}
		if _, err := p.ToDomain(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want an error naming %s, got %v", name, c.want, err)
		}
	}
}

// An AgentQuarantine names one valid SPIFFE id.
func TestLoadDirRefusesInvalidQuarantineAgent(t *testing.T) {
	load := func(agent string) error {
		dir := t.TempDir()
		doc := "apiVersion: cigua.dev/v1beta1\nkind: AgentQuarantine\nmetadata: {name: q}\nspec: {agent: \"" + agent + "\", reason: r}\n"
		if err := os.WriteFile(filepath.Join(dir, "q.yaml"), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadDir(dir)
		return err
	}
	if err := load("spiffe://acme.dev/ns/a/sa/b"); err != nil {
		t.Fatalf("valid quarantine refused: %v", err)
	}
	for _, agent := range []string{"", "spiffe://acme.dev/ns/*", "spiffe://Acme.dev/a", "spiffe://acme.dev/a/../b", "bot"} {
		if err := load(agent); err == nil {
			t.Errorf("agent %q: loaded", agent)
		}
	}
}

// String is a YAML flow mapping that reads back as the same rule, for
// a rule with every field set (a field added later is set here too), and
// leaves out the fields a rule leaves empty.
func TestDetectionRuleStringReadsBack(t *testing.T) {
	var full DetectionRule
	v := reflect.ValueOf(&full).Elem()
	for i := range v.NumField() {
		f := v.Field(i)
		switch f.Kind() {
		case reflect.String:
			f.SetString(cmp.Or(map[string]string{"ID": "CG-DLP-001", "Action": "redact", "Threshold": "0.7", "Detector": domain.DetectorAuto}[v.Type().Field(i).Name], "x"))
		case reflect.Int:
			f.SetInt(2)
		case reflect.Pointer:
			f.Set(reflect.New(f.Type().Elem()))
		default:
			t.Fatalf("DetectionRule.%s: set a %s here", v.Type().Field(i).Name, f.Kind())
		}
	}
	for _, r := range []DetectionRule{full, {ID: "CG-PI-001", Threshold: "0.30"}, {ID: "CG-DLP-001", Action: "redact"}} {
		s := r.String()
		var back DetectionRule
		if err := yaml.UnmarshalStrict([]byte(s), &back); err != nil || !reflect.DeepEqual(back, r) {
			t.Errorf("%s reads back as %#v (%v), want %#v", s, back, err, r)
		}
	}
	if got := (DetectionRule{ID: "CG-PI-001", Threshold: "0.30"}).String(); got != `{id: CG-PI-001, threshold: "0.30"}` {
		t.Errorf("String = %s", got)
	}
}

// WithThresholds sets the threshold on a copy: an existing rule keeps
// its other fields, an id without a rule gets one after the others, and the
// profile it was called on is not changed.
func TestWithThresholds(t *testing.T) {
	off := false
	p := &SecurityProfile{Spec: SecurityProfileSpec{Detections: []DetectionRule{
		{ID: "CG-DLP-001", Action: "redact", Threshold: "0.7", Detector: domain.DetectorAuto},
		{ID: "CG-TOX-001", Enabled: &off, MinDetectors: 2},
	}}}
	got, changes := p.WithThresholds(map[domain.DetectionID]float64{"CG-PI-001": 0.35, "CG-DLP-001": 0.6})
	if p.Spec.Detections[0].Threshold != "0.7" || len(p.Spec.Detections) != 2 {
		t.Fatalf("the original changed: %+v", p.Spec.Detections)
	}
	want := []string{`{id: CG-DLP-001, action: redact, threshold: "0.6", detector: auto}`, `{id: CG-TOX-001, enabled: false, minDetectors: 2}`, `{id: CG-PI-001, threshold: "0.35"}`}
	for i, r := range got.Spec.Detections {
		if r.String() != want[i] {
			t.Errorf("rule %d = %s, want %s", i, r, want[i])
		}
	}
	if len(changes) != 2 || changes[0].Old.String() != `{id: CG-DLP-001, action: redact, threshold: "0.7", detector: auto}` || changes[1].Old != nil || changes[1].New.ID != "CG-PI-001" {
		t.Fatalf("changes = %+v", changes)
	}
}

// A grant id holds the AgentPolicy's namespace, so same-name policies
// in two policy namespaces (ADR-0047) keep their own budgets; LegacyID is
// the id counters were written under before. A grant name may not hold "/",
// or one id could name two grants.
func TestAgentPolicyGrantIDHoldsNamespace(t *testing.T) {
	grant := func(ns, name string) (domain.Grant, error) {
		p := &AgentPolicy{Spec: AgentPolicySpec{Agents: []string{"*"}, Grants: []Grant{{Name: name, Tools: []ToolRule{{Tool: "refund"}}, MaxCalls: 2}}}}
		p.Name, p.Namespace = "support", ns
		dp, err := p.ToDomain()
		if err != nil {
			return domain.Grant{}, err
		}
		return dp.Grants[0], nil
	}
	a, _ := grant("team-a", "refund")
	b, _ := grant("team-b", "refund")
	if a.ID != "team-a/support/refund" || b.ID != "team-b/support/refund" {
		t.Fatalf("ids %q, %q: want the namespace in each", a.ID, b.ID)
	}
	if a.LegacyID != "support/refund" || b.LegacyID != "support/refund" {
		t.Fatalf("legacy ids %q, %q: want the id before B478", a.LegacyID, b.LegacyID)
	}
	if a.GrantedBy != "AgentPolicy team-a/support" {
		t.Fatalf("granted by %q: want the namespaced policy", a.GrantedBy)
	}
	if s, _ := grant("", "refund"); s.ID != "support/refund" || s.LegacyID != "" {
		t.Fatalf("a policy without a namespace keeps its id: %q legacy %q", s.ID, s.LegacyID)
	}
	if _, err := grant("team-a", "x/y"); err == nil || !strings.Contains(err.Error(), "/") {
		t.Fatalf("a grant name with \"/\" must be refused: %v", err)
	}
}

func TestAgentPolicyToolClassArguments(t *testing.T) {
	d, err := (&AgentPolicy{Spec: AgentPolicySpec{Agents: []string{"*"}, ToolClasses: []ToolClass{
		{Server: "lab", Tool: "run", Class: "privileged", WritesTo: []string{"path"}, ProgramArguments: []string{"cell_body"}}}}}).ToDomain()
	if err != nil {
		t.Fatal(err)
	}
	want := []domain.ToolClass{{Server: "lab", Tool: "run", Class: domain.ClassPrivileged, WritesTo: []string{"path"}, ProgramArguments: []string{"cell_body"}}}
	if !reflect.DeepEqual(d.ToolClasses, want) {
		t.Errorf("got %+v", d.ToolClasses)
	}
}

func TestSecurityProfileInjection(t *testing.T) {
	for name, c := range map[string]struct {
		in                    *InjectionSpec
		trustsUser, restricts bool
		bad                   bool
	}{
		"unset":                {nil, true, true, false},
		"empty":                {&InjectionSpec{}, true, true, false},
		"the defaults, named":  {&InjectionSpec{UserPrompts: "trusted", UntrustedContent: "restrict"}, true, true, false},
		"a public application": {&InjectionSpec{UserPrompts: "untrusted"}, false, true, false},
		"as before ADR-0088":   {&InjectionSpec{UserPrompts: "untrusted", UntrustedContent: "block"}, false, false, false},
		"another case":         {&InjectionSpec{UserPrompts: "Untrusted"}, false, false, true},
		"a typo":               {&InjectionSpec{UntrustedContent: "blocked"}, false, false, true},
	} {
		d, err := (&SecurityProfile{Spec: SecurityProfileSpec{Injection: c.in}}).ToDomain()
		if (err != nil) != c.bad {
			t.Errorf("%s: error %v", name, err)
			continue
		}
		if !c.bad && (d.Injection.TrustsUser() != c.trustsUser || d.Injection.Restricts() != c.restricts) {
			t.Errorf("%s: %+v", name, d.Injection)
		}
	}
}

// An order rule that would order nothing, or that could be read two ways, is
// refused at load.
func TestCallOrderIsValidated(t *testing.T) {
	convert := func(c CallOrder) (domain.AgentPolicy, error) {
		p := &AgentPolicy{Spec: AgentPolicySpec{Agents: []string{"spiffe://a/b"}, Flow: &FlowControl{CallOrder: []CallOrder{c}}}}
		return p.ToDomain()
	}
	got, err := convert(CallOrder{Tool: "apply_*", After: ToolRef{Tool: "check"}})
	if want := (domain.OrderRule{Tool: "apply_*", After: domain.ToolRef{Server: "*", Tool: "check"}}); err != nil || len(got.CallOrder) != 1 || got.CallOrder[0] != want {
		t.Fatalf("%+v, %v", got.CallOrder, err)
	}
	for name, c := range map[string]CallOrder{
		"no tool":              {After: ToolRef{Tool: "check"}},
		"no earlier tool":      {Tool: "apply"},
		"a glob to wait for":   {Tool: "apply", After: ToolRef{Tool: "check_*"}},
		"a server glob":        {Tool: "apply", After: ToolRef{Server: "ci-*", Tool: "check"}},
		"a broken glob":        {Tool: "apply[", After: ToolRef{Tool: "check"}},
		"a broken server glob": {Server: "{a", Tool: "apply", After: ToolRef{Tool: "check"}},
		"waits for itself":     {Server: "ops", Tool: "check", After: ToolRef{Tool: "check"}},
	} {
		if _, err := convert(c); err == nil || !strings.Contains(err.Error(), "flow.callOrder[0]") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestApprovedDefinitionsAreValidated(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	convert := func(d ApprovedDefinition) (domain.AgentPolicy, error) {
		p := &AgentPolicy{Spec: AgentPolicySpec{Agents: []string{"spiffe://a/b"}, ApprovedDefinitions: []ApprovedDefinition{d}}}
		return p.ToDomain()
	}
	got, err := convert(ApprovedDefinition{ToolRef: ToolRef{Tool: "pay"}, Digest: digest})
	if want := (domain.ToolDefinition{ToolRef: domain.ToolRef{Server: "*", Tool: "pay"}, Digest: digest}); err != nil || len(got.Definitions) != 1 || got.Definitions[0] != want {
		t.Fatalf("%+v, %v", got.Definitions, err)
	}
	for name, d := range map[string]ApprovedDefinition{
		"no tool":        {Digest: digest},
		"a tool glob":    {ToolRef: ToolRef{Tool: "pay_*"}, Digest: digest},
		"a server glob":  {ToolRef: ToolRef{Server: "*.example", Tool: "pay"}, Digest: digest},
		"no digest":      {ToolRef: ToolRef{Tool: "pay"}},
		"a short digest": {ToolRef: ToolRef{Tool: "pay"}, Digest: "sha256:aa"},
		"upper case":     {ToolRef: ToolRef{Tool: "pay"}, Digest: "sha256:" + strings.Repeat("A", 64)},
	} {
		if _, err := convert(d); err == nil || !strings.Contains(err.Error(), "approvedDefinitions[0]") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
