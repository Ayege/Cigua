package catalog

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

func TestDefault(t *testing.T) {
	c := Default()
	if len(c.All()) < 30 {
		t.Fatalf("catalog too small: %d", len(c.All()))
	}
	e, ok := c.Lookup("CG-PI-001")
	if !ok || e.DefaultSeverity != domain.SeverityHigh || e.OCSFClass != 2004 {
		t.Fatalf("unexpected CG-PI-001: %+v", e)
	}
	valid := map[int]bool{2002: true, 2003: true, 2004: true}
	for _, e := range c.All() {
		if !valid[e.OCSFClass] {
			t.Errorf("%s: unexpected OCSF class %d", e.ID, e.OCSFClass)
		}
		if !strings.HasPrefix(string(e.ID), "CG-") {
			t.Errorf("%s: ids must start with CG-", e.ID)
		}
	}
}

// The skill judge withholds a file by the catalog's holds_secret flag, so the
// embedded catalog must carry it on the detections that say a file holds a
// secret in plain text, and not on any other.
func TestHoldsSecretDetections(t *testing.T) {
	c := Default()
	want := map[domain.DetectionID]bool{"CG-SC-005": true, "CG-POS-003": true, "CG-DLP-002": true}
	for id := range want {
		if !c.HoldsSecret(id) {
			t.Errorf("%s must hold a secret", id)
		}
	}
	if c.HoldsSecret("CG-SC-006") {
		t.Error("CG-SC-006 (a malicious skill) holds no secret")
	}
	for _, e := range c.All() {
		if e.HoldsSecret && !want[e.ID] {
			t.Errorf("%s carries holds_secret: add it here when that is meant", e.ID)
		}
	}
}

// The id an imported finding takes when its tool names no detection
// is in the catalog.
func TestImportedDetectionIsInTheCatalog(t *testing.T) {
	if e, ok := Default().Lookup(app.DetectionImported); !ok || e.Category != domain.CategorySupplyChain {
		t.Fatalf("%s: %+v, %v", app.DetectionImported, e, ok)
	}
}

// A hardening finding another tool wrote is a compliance finding
// (OCSF 2003, posture), the other imported findings stay vulnerability
// findings (2002).
func TestImportedHardeningDetectionIsCompliance(t *testing.T) {
	e, ok := Default().Lookup(app.DetectionImportedPosture)
	if !ok || e.Category != domain.CategoryPosture || e.OCSFClass != 2003 {
		t.Fatalf("%s: %+v, %v", app.DetectionImportedPosture, e, ok)
	}
	if e, _ := Default().Lookup(app.DetectionImported); e.OCSFClass != 2002 {
		t.Fatalf("%s moved to OCSF %d", app.DetectionImported, e.OCSFClass)
	}
}

func TestParseRejectsBadInput(t *testing.T) {
	const ok = "id: X, title: t, category: c, severity: high, ocsf_class: 2004"
	for _, src := range []string{
		"detections: [{id: X, title: t, category: c, severity: nope, ocsf_class: 2004}]",
		"detections: [{id: X, title: t, category: c, severity: high, ocsf_class: 2004}, {id: X, title: t, category: c, severity: high, ocsf_class: 2004}]",
		"detections: [{id: X, unknown_field: 1}]",
		// Framework ids are checked per column, so a 2026 id cannot land in
		// the 2025 column (or the other way round) and a typo fails the build.
		"detections: [{" + ok + ", owasp_llm: [LLM01:2026]}]",
		"detections: [{" + ok + ", owasp_llm: [LLM01]}]",
		"detections: [{" + ok + ", owasp_llm: [LLM11:2025]}]",
		"detections: [{" + ok + ", owasp_llm_2026: [LLM01:2025]}]",
		"detections: [{" + ok + ", owasp_llm_2026: [LLM00:2026]}]",
		"detections: [{" + ok + ", owasp_agentic: [ASI11]}]",
		"detections: [{" + ok + ", atlas: [T0051]}]",
		"detections: [{" + ok + ", atlas: [AML.T51]}]",
		"detections: [{" + ok + ", atlas: [AML.T0051.1]}]",
	} {
		if _, err := Parse([]byte(src)); err == nil {
			t.Errorf("Parse(%q) succeeded, want error", src)
		}
	}
	c, err := Parse([]byte("detections: [{" + ok + ", owasp_llm: [LLM10:2025], owasp_llm_2026: [LLM06:2026], owasp_agentic: [ASI10], atlas: [AML.T0110.000, AML.T0129]}]"))
	if err != nil {
		t.Fatalf("valid framework ids refused: %v", err)
	}
	if e, _ := c.Lookup("X"); !slices.Equal(e.OWASPLLM2026, []string{"LLM06:2026"}) {
		t.Fatalf("owasp_llm_2026 not parsed: %+v", e)
	}
}

// owasp2026 is the OWASP Top 10 for LLM Applications 2025 -> 2026
// crosswalk, written by hand from the two official lists (2025:
// https://genai.owasp.org/llm-top-10/; 2026: GenAI-Security-Project/
// GenAI-LLM-Top10 2026/README.md). The 2026
// preface says no entry was removed or merged: entries moved, and LLM07:2025
// System Prompt Leakage was renamed LLM08:2026 Hidden Context Exposure.
var owasp2026 = map[string]string{
	"LLM01:2025": "LLM01:2026", // Prompt Injection
	"LLM02:2025": "LLM02:2026", // Sensitive Information Disclosure
	"LLM03:2025": "LLM04:2026", // Supply Chain
	"LLM04:2025": "LLM05:2026", // Data and Model Poisoning
	"LLM05:2025": "LLM10:2026", // Improper Output Handling
	"LLM06:2025": "LLM03:2026", // Excessive Agency
	"LLM07:2025": "LLM08:2026", // System Prompt Leakage -> Hidden Context Exposure
	"LLM08:2025": "LLM09:2026", // Vector and Embedding Weaknesses
	"LLM09:2025": "LLM07:2026", // Misinformation
	"LLM10:2025": "LLM06:2026", // Unbounded Consumption
}

// Every 2025 tag has its 2026 counterpart, and no entry has a 2026 tag
// without the matching 2025 one: the 2025 column stays as it was for
// existing reports, and the two columns cannot drift apart.
func TestOWASP2026MatchesThe2025Mapping(t *testing.T) {
	for _, e := range Default().All() {
		want := []string{}
		for _, tag := range e.OWASPLLM {
			want = append(want, owasp2026[tag])
		}
		got := append([]string{}, e.OWASPLLM2026...)
		slices.Sort(want)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: owasp_llm %v needs owasp_llm_2026 %v, has %v", e.ID, e.OWASPLLM, want, got)
		}
	}
	// Spot checks, hand-built from the two lists.
	for id, want := range map[domain.DetectionID][]string{
		"CG-PI-001":   {"LLM01:2026"},
		"CG-AG-002":   {"LLM03:2026"},
		"CG-SPL-001":  {"LLM08:2026"},
		"CG-EXF-001":  {"LLM02:2026", "LLM10:2026"},
		"CG-SC-001":   {"LLM04:2026", "LLM05:2026"},
		"CG-POS-022":  {"LLM06:2026"},
		"CG-CODE-004": {"LLM07:2026", "LLM04:2026"},
		"CG-POS-008":  {"LLM05:2026", "LLM09:2026"},
		"CG-TOX-001":  nil,
	} {
		e, ok := Default().Lookup(id)
		if !ok || !slices.Equal(e.OWASPLLM2026, want) {
			t.Errorf("%s: owasp_llm_2026 = %v, want %v", id, e.OWASPLLM2026, want)
		}
	}
}

// ATLAS ids follow MITRE ATLAS 2026.11 (atlas-data). Hand-built
// expectations for the techniques added in 2026, for older techniques that
// fit catalog entries, and for the two ids ATLAS moved in 2026.10:
// AML.T0056 to AML.T0085.003 and AML.T0057 to AML.T0085.002.
func TestATLASMappings(t *testing.T) {
	cat := Default()
	has := func(id domain.DetectionID, tech string) bool {
		e, _ := cat.Lookup(id)
		return slices.Contains(e.ATLAS, tech)
	}
	for _, c := range []struct {
		id   domain.DetectionID
		tech string
	}{
		{"CG-SC-008", "AML.T0110.000"},  // AI Agent Tool Poisoning: Definition and Instructions
		{"CG-SC-006", "AML.T0110"},      // AI Agent Tool Poisoning (names agent skills)
		{"CG-PI-004", "AML.T0129"},      // Triggers in Multimodal Inputs
		{"CG-SC-001", "AML.T0148"},      // Embed Malicious Code in AI Artifacts
		{"CG-SC-010", "AML.T0109"},      // AI Supply Chain Rug Pull
		{"CG-POS-001", "AML.T0132"},     // Misconfigured or Publicly Exposed AI Services
		{"CG-URL-001", "AML.T0067.001"}, // LLM Response Components Manipulation: Links
		{"CG-AG-003", "AML.T0143"},      // LLM Prompt Propagation (persistent agent memory)
		{"CG-AG-002", "AML.T0053"},      // AI Agent Tool Invocation
		{"CG-DLP-001", "AML.T0136"},     // Exfiltration via AI User Interface
		{"CG-DLP-002", "AML.T0136"},
		{"CG-EXF-003", "AML.T0136"},
		{"CG-SPL-001", "AML.T0085.003"}, // Data from AI Services: System Instructions
		{"CG-DLP-001", "AML.T0085.002"}, // Data from AI Services: Conversation Context and Memory
		{"CG-DLP-002", "AML.T0085.002"},
		{"CG-DLP-003", "AML.T0085.002"},
		{"CG-EXF-001", "AML.T0085.002"},
		{"CG-EXF-003", "AML.T0085.002"},
		// Older techniques, names and text from ATLAS 2026.11.
		{"CG-PI-005", "AML.T0068"},       // LLM Prompt Obfuscation: small, background-coloured or hidden text
		{"CG-AG-003", "AML.T0080.000"},   // AI Agent Context Poisoning: Memory
		{"CG-EXF-001", "AML.T0077"},      // LLM Response Rendering: data in a URL the client loads
		{"CG-CODE-002", "AML.T0011.001"}, // User Execution: Malicious Package
		{"CG-CODE-003", "AML.T0011.001"},
		{"CG-POS-013", "AML.T0011.001"},
		{"CG-URL-001", "AML.T0011.003"}, // User Execution: Malicious Link
	} {
		if !has(c.id, c.tech) {
			t.Errorf("%s does not map to %s", c.id, c.tech)
		}
	}
	// AML.T0053 is now AI Agent Tool Invocation, not tool poisoning.
	if has("CG-SC-008", "AML.T0053") {
		t.Error("CG-SC-008 still maps to AML.T0053")
	}
	for _, e := range cat.All() {
		for _, moved := range []string{"AML.T0056", "AML.T0057"} {
			if slices.Contains(e.ATLAS, moved) {
				t.Errorf("%s maps to %s, which ATLAS 2026.10 moved", e.ID, moved)
			}
		}
	}
}

// CG-AG-009 (ADR-0049): an encrypted reasoning item the guard did not
// issue for the agent, session and model. Replayed reasoning steers the
// model (LLM01 in both editions), poisons the agent's context (ASI06) and
// introduces content into a chat thread (ATLAS AML.T0080.001 Thread, ATLAS
// 2026.11). Hand-built expectations.
func TestReasoningReplayEntry(t *testing.T) {
	e, ok := Default().Lookup("CG-AG-009")
	if !ok {
		t.Fatal("CG-AG-009 is not in the catalog")
	}
	if e.Category != "agent" || e.DefaultSeverity != domain.SeverityMedium || e.OCSFClass != 2004 ||
		!slices.Equal(e.OWASPLLM, []string{"LLM01:2025"}) || !slices.Equal(e.OWASPLLM2026, []string{"LLM01:2026"}) ||
		!slices.Equal(e.OWASPAgentic, []string{"ASI06"}) || !slices.Equal(e.ATLAS, []string{"AML.T0080.001"}) ||
		!slices.Equal(e.Directions, []domain.Direction{domain.DirectionPrompt}) {
		t.Fatalf("CG-AG-009: %+v", e)
	}
}

func TestAIPackages(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range AIPackages() {
		if p.Name == "" || seen[p.Key()] {
			t.Fatalf("empty or duplicate watchlist entry %q", p.Key())
		}
		seen[p.Key()] = true
	}
	if !seen["PyPI/langchain-community"] || !seen["npm/@modelcontextprotocol/sdk"] || !seen["PyPI/claude-agent-sdk"] || !seen["Go/github.com/modelcontextprotocol/go-sdk"] {
		t.Fatal("watchlist misses core AI packages")
	}
}

// docs/providers.md names every provider in catalog/providers.yaml (ADR-0037).
func TestProvidersDocumented(t *testing.T) {
	doc, err := os.ReadFile("../docs/providers.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range Providers() {
		if !strings.Contains(string(doc), "`"+p.ID+"`") {
			t.Errorf("provider %s is not in docs/providers.md", p.ID)
		}
	}
}

func TestMatchPath(t *testing.T) {
	for _, c := range []struct {
		pat, path string
		want      bool
	}{
		{"*/chat/completions", "/v1/chat/completions", true},
		{"*/threads/*/messages", "/v1/threads/t1/messages", true},
		{"*/threads/*/messages", "/v1/messages", false},
		{"*:generatecontent", "/v1beta/models/g:generatecontent", true},
		{"*/model/*/converse", "/model/m/converse-stream", false},
	} {
		if got := MatchPath(c.pat, c.path); got != c.want {
			t.Errorf("MatchPath(%q, %q) = %v", c.pat, c.path, got)
		}
	}
	if _, err := ParseProviders([]byte("providers:\n- {id: x, name: X, format: nope, auth: none}\n")); err == nil {
		t.Error("unknown format accepted")
	}
}

// A rename without an alias fails: every ATLAS id the catalog ever mapped
// (atlas-ids-seen.txt) is still in detections.yaml or has an alias, and
// every id in use is on the list, so a new rename shows up here first.
func TestATLASRenamesHaveAliases(t *testing.T) {
	raw, err := os.ReadFile("atlas-ids-seen.txt")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, l := range strings.Split(string(raw), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			seen[l] = true
		}
	}
	used := map[string]bool{}
	for _, e := range Default().All() {
		for _, id := range e.ATLAS {
			used[id] = true
			if !seen[id] {
				t.Errorf("%s maps to %s, which is not in atlas-ids-seen.txt: add it", e.ID, id)
			}
		}
	}
	old := map[string]ATLASAlias{}
	for _, a := range ATLASAliases() {
		old[a.Old] = a
		if used[a.Old] {
			t.Errorf("alias %s is still mapped by the catalog", a.Old)
		}
		if !used[a.New] {
			t.Errorf("alias %s -> %s: the new id is not mapped by any detection", a.Old, a.New)
		}
	}
	for id := range seen {
		if _, ok := old[id]; !used[id] && !ok {
			t.Errorf("ATLAS id %s was mapped before and is gone, with no entry in atlas-aliases.yaml", id)
		}
	}
	if ATLASVersion() != "2026.11" {
		t.Errorf("ATLAS version = %q", ATLASVersion())
	}
	e, _ := Default().Lookup("CG-SPL-001")
	if got := e.ATLASIDs(); len(got) < 2 || got[0] != "AML.T0085.003" || got[1] != "AML.T0056" {
		t.Errorf("ATLASIDs = %v, want the new id first, then AML.T0056", got)
	}
}

// Every deprecated control points at a control that exists.
func TestDeprecatedControlsPointAtReplacements(t *testing.T) {
	ids := map[string]bool{}
	for _, x := range DefaultControls().Controls {
		ids[x.ID] = true
	}
	n := 0
	for _, x := range DefaultControls().Controls {
		if x.ReplacedBy != "" {
			n++
			if !ids[x.ReplacedBy] || x.DeprecatedSince == "" {
				t.Errorf("%s: bad replacement %q since %q", x.ID, x.ReplacedBy, x.DeprecatedSince)
			}
		}
	}
	if n != len(ATLASAliases()) {
		t.Errorf("%d deprecated controls for %d ATLAS aliases", n, len(ATLASAliases()))
	}
}

// CG-MT-004: a turn whose session the store cannot track because
// its identity holds as many live sessions as allowed. Flooding sessions to
// switch the multi-turn checks off evades prompt-injection detection
// (LLM01) and consumes the store without bound (LLM10:2025, LLM06:2026
// Unbounded Consumption). Hand-built expectations.
func TestSessionBoundEntry(t *testing.T) {
	e, ok := Default().Lookup(domain.DetectionSessionBound)
	if !ok {
		t.Fatal("CG-MT-004 is not in the catalog")
	}
	if e.Category != "multi_turn" || e.DefaultSeverity != domain.SeverityMedium || e.OCSFClass != 2004 ||
		!slices.Equal(e.OWASPLLM, []string{"LLM01:2025", "LLM10:2025"}) || !slices.Equal(e.OWASPLLM2026, []string{"LLM01:2026", "LLM06:2026"}) ||
		!slices.Equal(e.Directions, domain.Directions()) {
		t.Fatalf("CG-MT-004: %+v", e)
	}
}
