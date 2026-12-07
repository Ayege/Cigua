package catalog

import (
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

func TestDefaultControls(t *testing.T) {
	c := DefaultControls()
	for _, fw := range []string{"owasp-llm-2025", "owasp-llm-2026", "owasp-agentic", "mitre-atlas", "nist-ai-rmf", "nist-ai-600-1", "iso-42001", "eu-ai-act", "soc2"} {
		if _, ok := c.Framework(fw); !ok || len(c.For(fw)) == 0 {
			t.Errorf("framework %s missing or without controls", fw)
		}
	}
}

// The 2026 list, hand-copied from GenAI-Security-Project/GenAI-LLM-Top10
// 2026/README.md (published 2026-08-03/04). Titles are lower-cased the way
// the control catalog paraphrases them.
func TestOWASP2026Controls(t *testing.T) {
	want := []struct{ id, ref, title string }{
		{"owasp-llm-2026-01", "LLM01:2026", "Prompt injection"},
		{"owasp-llm-2026-02", "LLM02:2026", "Sensitive information disclosure"},
		{"owasp-llm-2026-03", "LLM03:2026", "Excessive agency"},
		{"owasp-llm-2026-04", "LLM04:2026", "Supply chain"},
		{"owasp-llm-2026-05", "LLM05:2026", "Data and model poisoning"},
		{"owasp-llm-2026-06", "LLM06:2026", "Unbounded consumption"},
		{"owasp-llm-2026-07", "LLM07:2026", "Misinformation"},
		{"owasp-llm-2026-08", "LLM08:2026", "Hidden context exposure"},
		{"owasp-llm-2026-09", "LLM09:2026", "Vector and embedding weaknesses"},
		{"owasp-llm-2026-10", "LLM10:2026", "Improper output handling"},
	}
	got := DefaultControls().For("owasp-llm-2026")
	if len(got) != len(want) {
		t.Fatalf("owasp-llm-2026 has %d controls, want %d", len(got), len(want))
	}
	for i, w := range want {
		if got[i].ID != w.id || got[i].Ref != w.ref || got[i].Title != w.title {
			t.Errorf("control %d = %s %s %q, want %s %s %q", i, got[i].ID, got[i].Ref, got[i].Title, w.id, w.ref, w.title)
		}
	}
	// A 2026 control serves the same detections as its 2025 counterpart.
	c := DefaultControls()
	byID := map[string]domain.Control{}
	for _, x := range c.Controls {
		byID[x.ID] = x
	}
	for old, cur := range map[string]string{"owasp-llm-03": "owasp-llm-2026-04", "owasp-llm-06": "owasp-llm-2026-03", "owasp-llm-07": "owasp-llm-2026-08", "owasp-llm-05": "owasp-llm-2026-10"} {
		a, b := byID[old].Detections, byID[cur].Detections
		if len(a) == 0 || len(a) != len(b) {
			t.Errorf("%s serves %d detections, %s serves %d", old, len(a), cur, len(b))
		}
	}
}

// Every ATLAS id in the detection catalog has a mitre-atlas control whose
// ref is that id, so OSCAL reports list it and a new id cannot be added
// without looking up its current ATLAS name.
func TestEveryATLASIDHasAControl(t *testing.T) {
	refs := map[string]bool{}
	for _, x := range DefaultControls().For("mitre-atlas") {
		refs[x.Ref] = true
	}
	for _, e := range Default().All() {
		for _, tech := range e.ATLAS {
			if !refs[tech] {
				t.Errorf("%s maps to %s, which has no mitre-atlas control", e.ID, tech)
			}
		}
	}
}

// Drift test (Phase 20.1): every detection id in the live catalog maps to at
// least one control. A new id fails the build until it is mapped, either by
// a `match` rule (tag or category) or explicitly.
func TestEveryDetectionMapsToAControl(t *testing.T) {
	mapped := DefaultControls().Mapped()
	for _, e := range Default().All() {
		if len(mapped[e.ID]) == 0 {
			t.Errorf("%s (%s) maps to no control in catalog/controls.yaml", e.ID, e.Category)
		}
	}
}

func TestOWASPControlsAreDerivedFromTheCatalog(t *testing.T) {
	c := DefaultControls()
	check := func(e domain.CatalogEntry, tag, id string) {
		for _, x := range c.Controls {
			if x.ID == id && contains(x.Detections, e.ID) {
				return
			}
		}
		t.Errorf("%s is tagged %s but control %s does not list it", e.ID, tag, id)
	}
	for _, e := range Default().All() {
		for _, tag := range e.OWASPLLM {
			check(e, tag, "owasp-llm-"+strings.TrimSuffix(strings.TrimPrefix(tag, "LLM"), ":2025"))
		}
		for _, tag := range e.OWASPLLM2026 {
			check(e, tag, "owasp-llm-2026-"+strings.TrimSuffix(strings.TrimPrefix(tag, "LLM"), ":2026"))
		}
	}
}

func contains(ids []domain.DetectionID, id domain.DetectionID) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}

func TestParseControlsRejectsBadInput(t *testing.T) {
	det := Default()
	for name, y := range map[string]string{
		"unknown framework":   "frameworks: [{id: a}]\ncontrols: [{id: x, framework: b, evidence: [{kind: audit}]}]",
		"duplicate control":   "frameworks: [{id: a}]\ncontrols: [{id: x, framework: a, evidence: [{kind: audit}]}, {id: x, framework: a, evidence: [{kind: audit}]}]",
		"unknown detection":   "frameworks: [{id: a}]\ncontrols: [{id: x, framework: a, detections: [CG-NOPE-001], evidence: [{kind: audit}]}]",
		"unknown kind":        "frameworks: [{id: a}]\ncontrols: [{id: x, framework: a, evidence: [{kind: vibes}]}]",
		"no evidence":         "frameworks: [{id: a}]\ncontrols: [{id: x, framework: a}]",
		"unknown risk tier":   "frameworks: [{id: a}]\ncontrols: [{id: x, framework: a, applies_to: [huge], evidence: [{kind: audit}]}]",
		"unknown field":       "frameworks: [{id: a}]\ncontrols: [{id: x, framework: a, status: compliant, evidence: [{kind: audit}]}]",
		"duplicate framework": "frameworks: [{id: a}, {id: a}]\ncontrols: []",
		"unknown match key":   "frameworks: [{id: a}]\ncontrols: [{id: x, framework: a, match: {owasp_llm_2027: [LLM01:2027]}, evidence: [{kind: audit}]}]",
	} {
		if _, err := ParseControls([]byte(y), det); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}
