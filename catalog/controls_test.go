package catalog

import (
	"strings"
	"testing"

	"github.com/thureon/thureon/core/domain"
)

func TestDefaultControls(t *testing.T) {
	c := DefaultControls()
	for _, fw := range []string{"owasp-llm-2025", "owasp-agentic", "mitre-atlas", "nist-ai-rmf", "nist-ai-600-1", "iso-42001", "eu-ai-act", "soc2"} {
		if _, ok := c.Framework(fw); !ok || len(c.For(fw)) == 0 {
			t.Errorf("framework %s missing or without controls", fw)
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
	for _, e := range Default().All() {
		for _, tag := range e.OWASPLLM {
			id := "owasp-llm-" + strings.TrimSuffix(strings.TrimPrefix(tag, "LLM"), ":2025")
			found := false
			for _, x := range c.Controls {
				if x.ID == id && contains(x.Detections, e.ID) {
					found = true
				}
			}
			if !found {
				t.Errorf("%s is tagged %s but control %s does not list it", e.ID, tag, id)
			}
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
		"unknown detection":   "frameworks: [{id: a}]\ncontrols: [{id: x, framework: a, detections: [TH-NOPE-001], evidence: [{kind: audit}]}]",
		"unknown kind":        "frameworks: [{id: a}]\ncontrols: [{id: x, framework: a, evidence: [{kind: vibes}]}]",
		"no evidence":         "frameworks: [{id: a}]\ncontrols: [{id: x, framework: a}]",
		"unknown risk tier":   "frameworks: [{id: a}]\ncontrols: [{id: x, framework: a, applies_to: [huge], evidence: [{kind: audit}]}]",
		"unknown field":       "frameworks: [{id: a}]\ncontrols: [{id: x, framework: a, status: compliant, evidence: [{kind: audit}]}]",
		"duplicate framework": "frameworks: [{id: a}, {id: a}]\ncontrols: []",
	} {
		if _, err := ParseControls([]byte(y), det); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}
