package app

import (
	"context"
	"fmt"
	"strings"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Built-in detectors are small, deterministic rules that close known bypasses
// (expansion plan, Phase 10 additions). They are not ML detectors: anything
// that needs a model stays a plugin. They run in process because they parse
// only text already decoded by the guard, use only the standard library, and
// keep no state per request.

// Built-in detector names, as they appear in verdicts and metrics.
const (
	DetectorExfil    = "cigua-exfil"
	DetectorPackages = "cigua-packages"
	builtinVersion   = "0.1.0"
)

// AttrAllowedRenderDomains is the content attribute carrying the profile's
// AllowedRenderDomains (comma-separated). Adapters set it from the profile
// only, never from caller input.
const AttrAllowedRenderDomains = "allowed_render_domains"

// BuiltinDetectors is a ports.DetectorRunner for the built-in rules.
type BuiltinDetectors struct {
	// Packages enables CG-CODE-002/003; nil disables the package detector.
	Packages *PackageGuard
	// ToolOrder says what a tool description tells the model that it has no
	// reason to, or ""; nil disables the tool-description detector.
	ToolOrder func(text string) string
}

// Detectors implements ports.DetectorRunner.
func (b *BuiltinDetectors) Detectors() []ports.DetectorRef {
	refs := []ports.DetectorRef{{Name: DetectorExfil, Version: builtinVersion,
		Detections: []domain.DetectionID{IDExfilURL},
		// Replies render URLs; tool calls fetch them (a URL argument that
		// carries encoded data leaves through the tool).
		Directions: []domain.Direction{domain.DirectionResponse, domain.DirectionToolCall}}}
	refs = append(refs, ports.DetectorRef{Name: DetectorPromptLeak, Version: builtinVersion,
		Detections: []domain.DetectionID{IDPromptLeak}, Directions: []domain.Direction{domain.DirectionResponse}})
	// Prompts are not read: a user may paste a command to ask about it. Tool
	// results are read at report level only (toolResultScore).
	refs = append(refs, ports.DetectorRef{Name: DetectorCodeSafety, Version: builtinVersion,
		Detections: []domain.DetectionID{IDMaliciousCode, IDAgentCodeExec},
		Directions: []domain.Direction{domain.DirectionResponse, domain.DirectionToolCall, domain.DirectionToolResult}})
	if b.ToolOrder != nil {
		refs = append(refs, ports.DetectorRef{Name: DetectorToolDescriptions, Version: builtinVersion,
			Detections: []domain.DetectionID{IDIndirectInjection}, Directions: []domain.Direction{domain.DirectionToolResult}})
	}
	if b.Packages != nil {
		refs = append(refs, ports.DetectorRef{Name: DetectorPackages, Version: builtinVersion,
			Detections: []domain.DetectionID{IDMaliciousPackage, IDTyposquatPackage},
			Directions: []domain.Direction{domain.DirectionResponse, domain.DirectionToolCall}})
	}
	return refs
}

// Detect implements ports.DetectorRunner.
func (b *BuiltinDetectors) Detect(ctx context.Context, name string, c domain.Content) (ports.DetectResult, error) {
	switch {
	case name == DetectorExfil:
		return ports.DetectResult{Detections: DetectExfil(string(c.Body), domainList(c.Attributes[AttrAllowedRenderDomains]))}, nil
	case name == DetectorCodeSafety:
		return ports.DetectResult{Detections: notedPrograms(detectCodeSafety(string(c.Body), c.Direction, c.ProgramArguments), c.ProgramNotes)}, nil
	case name == DetectorPromptLeak:
		return ports.DetectResult{Detections: DetectPromptLeak(string(c.Body), string(c.System))}, nil
	case name == DetectorToolDescriptions && b.ToolOrder != nil:
		return ports.DetectResult{Detections: detectToolOrders(c, b.ToolOrder)}, nil
	case name == DetectorPackages && b.Packages != nil:
		return ports.DetectResult{Detections: b.Packages.Detect(ctx, string(c.Body))}, nil
	}
	return ports.DetectResult{}, fmt.Errorf("no built-in detector %q", name)
}

// MultiDetectors joins detector runners. On a name clash the first runner
// wins. Detector names are fixed when runners are built (plugins described
// later keep their name), so the name index is built once.
type MultiDetectors struct {
	runners []ports.DetectorRunner
	byName  map[string]ports.DetectorRunner
}

// NewMultiDetectors joins runners.
func NewMultiDetectors(runners ...ports.DetectorRunner) *MultiDetectors {
	m := &MultiDetectors{runners: runners, byName: map[string]ports.DetectorRunner{}}
	for _, r := range runners {
		for _, ref := range r.Detectors() {
			if _, dup := m.byName[ref.Name]; !dup {
				m.byName[ref.Name] = r
			}
		}
	}
	return m
}

// Detectors implements ports.DetectorRunner. Refs are read from the runners
// each time because plugin metadata (ids, directions) arrives after Describe.
func (m *MultiDetectors) Detectors() []ports.DetectorRef {
	var out []ports.DetectorRef
	for _, r := range m.runners {
		for _, ref := range r.Detectors() {
			if m.byName[ref.Name] == r {
				out = append(out, ref)
			}
		}
	}
	return out
}

// Detect implements ports.DetectorRunner.
func (m *MultiDetectors) Detect(ctx context.Context, name string, c domain.Content) (ports.DetectResult, error) {
	r, ok := m.byName[name]
	if !ok {
		return ports.DetectResult{}, fmt.Errorf("no detector %q", name)
	}
	return r.Detect(ctx, name, c)
}

// domainList splits a comma-separated host list (DetectExfil normalizes it).
func domainList(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}
