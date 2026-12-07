package catalog

import (
	_ "embed"
	"fmt"
	"slices"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/core/domain"
)

//go:embed controls.yaml
var controlsYAML []byte

type controlsFile struct {
	Frameworks []struct {
		ID      string `json:"id"`
		Title   string `json:"title"`
		Version string `json:"version"`
		URL     string `json:"url"`
	} `json:"frameworks"`
	Controls []struct {
		ID         string   `json:"id"`
		Framework  string   `json:"framework"`
		Ref        string   `json:"ref"`
		Title      string   `json:"title"`
		Detections []string `json:"detections"`
		Match      struct {
			OWASPLLM     []string `json:"owasp_llm"`
			OWASPLLM2026 []string `json:"owasp_llm_2026"`
			OWASPAgentic []string `json:"owasp_agentic"`
			ATLAS        []string `json:"atlas"`
			Category     []string `json:"category"`
		} `json:"match"`
		AppliesTo  []string `json:"applies_to"`
		Deprecated struct {
			ReplacedBy string `json:"replaced_by"`
			Since      string `json:"since"`
		} `json:"deprecated"`
		Evidence []struct {
			Kind string   `json:"kind"`
			IDs  []string `json:"ids"`
			Tag  string   `json:"tag"`
			Note string   `json:"note"`
		} `json:"evidence"`
	} `json:"controls"`
}

// Controls is the parsed control catalog.
type Controls struct {
	Frameworks []domain.Framework
	Controls   []domain.Control
}

// Framework returns a framework by id.
func (c *Controls) Framework(id string) (domain.Framework, bool) {
	for _, f := range c.Frameworks {
		if f.ID == id {
			return f, true
		}
	}
	return domain.Framework{}, false
}

// For returns the controls of one framework, in catalog order.
func (c *Controls) For(framework string) []domain.Control {
	var out []domain.Control
	for _, x := range c.Controls {
		if x.Framework == framework {
			out = append(out, x)
		}
	}
	return out
}

// Mapped returns the control ids each detection id maps to.
func (c *Controls) Mapped() map[domain.DetectionID][]string {
	out := map[domain.DetectionID][]string{}
	for _, x := range c.Controls {
		for _, id := range x.Detections {
			out[id] = append(out[id], x.ID)
		}
	}
	return out
}

// DefaultControls parses the embedded control catalog against the embedded
// detection catalog. It panics only if the embedded files are invalid, which
// TestDefaultControls prevents from being released.
func DefaultControls() *Controls {
	c, err := ParseControls(controlsYAML, Default())
	if err != nil {
		panic(err)
	}
	return c
}

// ParseControls parses control YAML. `match` rules derive each control's
// detections from the detection catalog, so the mapping lives in one place.
func ParseControls(b []byte, det *domain.Catalog) (*Controls, error) {
	var f controlsFile
	if err := yaml.UnmarshalStrict(b, &f); err != nil {
		return nil, fmt.Errorf("controls: %w", err)
	}
	out := &Controls{}
	fws := map[string]bool{}
	for _, fw := range f.Frameworks {
		if fw.ID == "" || fws[fw.ID] {
			return nil, fmt.Errorf("controls: empty or duplicate framework id %q", fw.ID)
		}
		fws[fw.ID] = true
		out.Frameworks = append(out.Frameworks, domain.Framework{ID: fw.ID, Title: fw.Title, Version: fw.Version, URL: fw.URL})
	}
	seen := map[string]bool{}
	for _, x := range f.Controls {
		switch {
		case x.ID == "" || seen[x.ID]:
			return nil, fmt.Errorf("controls: empty or duplicate control id %q", x.ID)
		case !fws[x.Framework]:
			return nil, fmt.Errorf("control %s: unknown framework %q", x.ID, x.Framework)
		case len(x.Evidence) == 0:
			return nil, fmt.Errorf("control %s: no evidence requirement", x.ID)
		}
		seen[x.ID] = true
		ctl := domain.Control{ID: x.ID, Framework: x.Framework, Ref: x.Ref, Title: x.Title,
			ReplacedBy: x.Deprecated.ReplacedBy, DeprecatedSince: x.Deprecated.Since}
		for _, t := range x.AppliesTo {
			if !slices.Contains(domain.RiskTiers, t) {
				return nil, fmt.Errorf("control %s: unknown risk tier %q", x.ID, t)
			}
			ctl.AppliesTo = append(ctl.AppliesTo, t)
		}
		ids := map[domain.DetectionID]bool{}
		add := func(id domain.DetectionID) error {
			if _, ok := det.Lookup(id); !ok {
				return fmt.Errorf("control %s: unknown detection id %s", x.ID, id)
			}
			if !ids[id] {
				ids[id] = true
				ctl.Detections = append(ctl.Detections, id)
			}
			return nil
		}
		for _, id := range x.Detections {
			if err := add(domain.DetectionID(id)); err != nil {
				return nil, err
			}
		}
		for _, e := range det.All() {
			if anyIn(x.Match.OWASPLLM, e.OWASPLLM) || anyIn(x.Match.OWASPLLM2026, e.OWASPLLM2026) || anyIn(x.Match.OWASPAgentic, e.OWASPAgentic) ||
				anyIn(x.Match.ATLAS, e.ATLAS) || slices.Contains(x.Match.Category, string(e.Category)) {
				_ = add(e.ID)
			}
		}
		for _, ev := range x.Evidence {
			k := domain.EvidenceKind(ev.Kind)
			if !slices.Contains(domain.EvidenceKinds, k) {
				return nil, fmt.Errorf("control %s: unknown evidence kind %q", x.ID, ev.Kind)
			}
			req := domain.EvidenceRequirement{Kind: k, Tag: ev.Tag, Note: ev.Note}
			for _, id := range ev.IDs {
				if _, ok := det.Lookup(domain.DetectionID(id)); !ok {
					return nil, fmt.Errorf("control %s: evidence names unknown detection id %s", x.ID, id)
				}
				req.IDs = append(req.IDs, domain.DetectionID(id))
			}
			if k == domain.EvidenceScorecard && req.IDs == nil {
				// Bench measures detectors and scanners; posture rules are
				// covered by Rego unit tests, so they never need a scorecard.
				req.IDs = []domain.DetectionID{}
				for _, id := range ctl.Detections {
					if e, _ := det.Lookup(id); e.Category != domain.CategoryPosture {
						req.IDs = append(req.IDs, id)
					}
				}
			}
			ctl.Evidence = append(ctl.Evidence, req)
		}
		out.Controls = append(out.Controls, ctl)
	}
	return out, nil
}

func anyIn(want, have []string) bool {
	for _, w := range want {
		if slices.Contains(have, w) {
			return true
		}
	}
	return false
}
