package domain

import (
	"errors"
	"strings"
	"testing"
)

func TestActions(t *testing.T) {
	for _, n := range []string{"allow", "FLAG", "redact", "require_approval", "Block"} {
		a, err := ParseAction(n)
		if err != nil || !equalFold(a.String(), n) {
			t.Errorf("ParseAction(%q) = %v, %v", n, a, err)
		}
	}
	// Unknown input fails closed.
	if a, err := ParseAction("permit"); err == nil || a != ActionBlock {
		t.Errorf("unknown action = %v, %v; want block + error", a, err)
	}
	if Action(99).String() != "block" || Stricter(ActionRedact, ActionFlag) != ActionRedact || Stricter(ActionAllow, ActionBlock) != ActionBlock {
		t.Error("action ordering broken")
	}
	for a, want := range map[Action]bool{ActionAllow: true, ActionFlag: true, ActionRedact: false, ActionRequireApproval: false, ActionBlock: false, -1: false} {
		if a.Passes() != want {
			t.Errorf("%v.Passes() = %v, want %v", a, !want, want)
		}
	}
}

func TestSeverities(t *testing.T) {
	fs := []Finding{{Severity: SeverityLow}, {Severity: SeverityCritical}, {Severity: SeverityMedium}}
	if MaxSeverity(fs) != SeverityCritical || MaxSeverity(nil) != SeverityUnknown {
		t.Error("MaxSeverity broken")
	}
	if !fs[1].AtLeast(SeverityHigh) || fs[0].AtLeast(SeverityMedium) {
		t.Error("AtLeast broken")
	}
	if _, err := ParseSeverity("catastrophic"); err == nil {
		t.Error("unknown severity accepted")
	}
}

func TestProfileDefaults(t *testing.T) {
	p := Profile{DefaultAction: ActionFlag, FailureModes: map[Direction]FailureMode{DirectionPrompt: FailClosed},
		Detections: map[DetectionID]DetectionRule{"CG-PI-001": {Enabled: false}}}
	// Tool traffic fails closed and chat fails open unless configured.
	if p.FailureMode(DirectionToolCall) != FailClosed || p.FailureMode(DirectionToolResult) != FailClosed ||
		p.FailureMode(DirectionResponse) != FailOpen || p.FailureMode(DirectionPrompt) != FailClosed {
		t.Error("failure-mode defaults broken")
	}
	if p.Rule("CG-PI-001").Enabled {
		t.Error("explicit rule ignored")
	}
	if r := p.Rule("CG-DLP-001"); !r.Enabled || r.Action != ActionFlag || r.Threshold != 0.5 {
		t.Errorf("default rule = %+v", r)
	}
}

func TestDirectionValid(t *testing.T) {
	for _, d := range Directions() {
		if !d.Valid() {
			t.Errorf("%s: not valid", d)
		}
	}
	for _, d := range []Direction{"", "prompt", "Prompt", "TOOLCALL", "TOOL_CALL "} {
		if d.Valid() {
			t.Errorf("%q: valid", d)
		}
	}
}

func TestCatalogAndScores(t *testing.T) {
	e := func(id string, sev Severity) CatalogEntry {
		return CatalogEntry{ID: DetectionID(id), Title: id, Category: CategoryPromptInjection, DefaultSeverity: sev, OCSFClass: 2004}
	}
	c, err := NewCatalog([]CatalogEntry{e("CG-B", SeverityHigh), e("CG-A", SeverityLow)})
	if err != nil {
		t.Fatal(err)
	}
	if all := c.All(); len(all) != 2 || c.Severity("CG-B") != SeverityHigh {
		t.Fatalf("catalog = %+v", all)
	}
	for _, bad := range [][]CatalogEntry{
		{e("CG-A", SeverityLow), e("CG-A", SeverityLow)},                                // duplicate
		{{ID: "CG-C", DefaultSeverity: SeverityLow, OCSFClass: 1}},                      // no category
		{{ID: "CG-C", Category: CategoryPromptInjection, OCSFClass: 1}},                 // no severity
		{{ID: "CG-C", Category: CategoryPromptInjection, DefaultSeverity: SeverityLow}}, // no OCSF class
		{{}}, // no id
	} {
		if _, err := NewCatalog(bad); err == nil {
			t.Errorf("invalid catalog accepted: %+v", bad)
		}
	}
	s := DetectionScore{TP: 0, FP: 0, FN: 0, TN: 3}
	s.Derive()
	if s.Precision != 1 || s.Recall != 0 || s.F1 != 0 || s.FPR != 0 {
		t.Errorf("empty-class scores = %+v", s)
	}
	sc := Scorecard{Detections: []DetectionScore{{ID: "CG-A", F1: 0.5}}}
	if d, ok := sc.Score("CG-A"); !ok || d.F1 != 0.5 {
		t.Error("Score lookup broken")
	}
	if _, ok := sc.Score("CG-Z"); ok {
		t.Error("missing id found")
	}
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i]|0x20, b[i]|0x20
		if x != y {
			return false
		}
	}
	return true
}

func TestGlobMatch(t *testing.T) {
	for _, c := range []struct {
		p, s string
		want bool
	}{{"spiffe://a/*", "spiffe://a/x/y", true}, {"spiffe://a/*", "spiffe://b/x", false}, {"a*c*e", "abcde", true}, {"a*c*e", "abde", false},
		{"exact", "exact", true}, {"exact", "exact2", false}, {"*", "", true}, {"lookup_*", "lookup_x", true}, {"*.corp", "a.b.corp", true}, {"a*a", "a", false}} {
		if GlobMatch(c.p, c.s) != c.want {
			t.Errorf("GlobMatch(%q, %q) != %v", c.p, c.s, c.want)
		}
	}
}

// The guard reads a route's JSON-RPC protocols from its GatewayPolicy.
func TestGatewayRouteCarries(t *testing.T) {
	for _, c := range []struct {
		r    GatewayRoute
		p    Protocol
		want bool
	}{
		{GatewayRoute{Protocols: []string{"MCP"}}, ProtocolMCP, true},
		{GatewayRoute{Protocols: []string{"LLM_CHAT", " a2a "}}, ProtocolA2A, true},
		{GatewayRoute{MCPAuth: true}, ProtocolMCP, true},
		{GatewayRoute{MCPAuth: true}, ProtocolA2A, false},
		{GatewayRoute{}, ProtocolLLMChat, false},
		{GatewayRoute{Protocols: []string{"LLM_CHAT"}}, ProtocolMCP, false},
	} {
		if got := c.r.Carries(c.p); got != c.want {
			t.Errorf("%+v carries %s: %v, want %v", c.r, c.p, got, c.want)
		}
	}
}

// An input that names a direction is refused unless it is one of the
// four, with an invalid-request error that lists them.
func TestParseDirection(t *testing.T) {
	for _, d := range Directions() {
		if got, err := ParseDirection(string(d)); err != nil || got != d {
			t.Errorf("ParseDirection(%s) = %q, %v", d, got, err)
		}
	}
	for _, s := range []string{"", "prompt", "TOOLCALL", "sideways"} {
		_, err := ParseDirection(s)
		if err == nil || !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "PROMPT, RESPONSE, TOOL_CALL, TOOL_RESULT") {
			t.Errorf("ParseDirection(%q): %v, want an invalid-request error naming the four", s, err)
		}
	}
}

// An input that names a protocol is refused unless it is one of the
// three, with an invalid-request error that lists them.
func TestParseProtocol(t *testing.T) {
	for _, p := range Protocols() {
		if got, err := ParseProtocol(string(p)); err != nil || got != p {
			t.Errorf("ParseProtocol(%s) = %q, %v", p, got, err)
		}
	}
	for _, s := range []string{"", "mcp", "LLM-CHAT", "GRPC"} {
		_, err := ParseProtocol(s)
		if err == nil || !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "LLM_CHAT, MCP, A2A") {
			t.Errorf("ParseProtocol(%q): %v, want an invalid-request error naming the three", s, err)
		}
	}
}

func TestPinnedByDigest(t *testing.T) {
	hex := strings.Repeat("a", 64)
	for ref, want := range map[string]bool{
		"ghcr.io/ayege/cigua@sha256:" + hex:        true,
		"localhost:5000/cigua:1@sha256:" + hex:     true,
		"ghcr.io/ayege/cigua:1":                    false,
		"@sha256:" + hex:                           false,
		"ghcr.io/ayege/cigua@sha256:abcd":          false,
		"ghcr.io/ayege/cigua@sha256:" + hex + "\n": false,
		"ghcr.io/ayege/cigua@sha512:" + hex:        false,
	} {
		if got := PinnedByDigest(ref); got != want {
			t.Errorf("PinnedByDigest(%q) = %v, want %v", ref, got, want)
		}
	}
}

// A sweep over attacks only says nothing about false alarms, so it
// recommends no threshold: the lowest would win on recall alone.
func TestSweepWithoutBenignSamples(t *testing.T) {
	sw := Sweep{MaxFPR: 0.01, Points: []ThresholdPoint{{Threshold: 0.05, DetectionScore: DetectionScore{TP: 10, Recall: 1}}}}
	sw.Recommend()
	if sw.Found {
		t.Errorf("recommended %+v without a benign sample", sw.Recommended)
	}
}

func TestEntityID(t *testing.T) {
	id, err := ParseEntityID("session:spiffe://a/ns/b/sa/c/s-1")
	if err != nil || id.Kind != EntitySession || id.Value != "spiffe://a/ns/b/sa/c/s-1" || id.String() != "session:spiffe://a/ns/b/sa/c/s-1" {
		t.Fatalf("id = %+v, %v", id, err)
	}
	if id != SessionEntity("spiffe://a/ns/b/sa/c", "s-1") || id.IsZero() || !(EntityID{}).IsZero() {
		t.Error("SessionEntity or IsZero")
	}
	for _, bad := range []string{"", "asset", "asset:", "thing:1"} {
		if _, err := ParseEntityID(bad); err == nil {
			t.Errorf("ParseEntityID(%q) passed", bad)
		}
	}
	if Weakest(KeyStrong, KeyStrong) != KeyStrong || Weakest(KeyStrong, KeyWeak) != KeyWeak || Weakest(KeyWeak, KeyStrong) != KeyWeak {
		t.Error("Weakest")
	}
	inc := Incident{ID: "i", Severity: SeverityHigh, Members: []IncidentMember{{Severity: SeverityCritical}}, Priority: Priority{Band: SeverityCritical}}
	if inc.Holds() || inc.Entity().String() != "incident:i" {
		t.Error("an incident below its member holds")
	}
	inc.Severity = SeverityCritical
	if !inc.Holds() {
		t.Error("Holds")
	}
}
