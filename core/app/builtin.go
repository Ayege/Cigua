package app

import (
	"context"
	"fmt"
	"strings"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
)

// Built-in detectors are small, deterministic rules that close known bypasses
// (expansion plan, Phase 10 additions). They are not ML detectors: anything
// that needs a model stays a plugin. They run in process because they parse
// only text already decoded by the guard, use only the standard library, and
// keep no state per request.

// Built-in detector names, as they appear in verdicts and metrics.
const (
	DetectorExfil    = "thureon-exfil"
	DetectorPackages = "thureon-packages"
	builtinVersion   = "0.1.0"
)

// AttrAllowedRenderDomains is the content attribute carrying the profile's
// AllowedRenderDomains (comma-separated). Adapters set it from the profile
// only, never from caller input.
const AttrAllowedRenderDomains = "allowed_render_domains"

// BuiltinDetectors is a ports.DetectorRunner for the built-in rules.
type BuiltinDetectors struct {
	// Packages enables TH-CODE-002/003; nil disables the package detector.
	Packages *PackageGuard
	// NoExfil disables TH-EXF-001.
	NoExfil bool
}

// Detectors implements ports.DetectorRunner.
func (b *BuiltinDetectors) Detectors() []ports.DetectorRef {
	var refs []ports.DetectorRef
	if !b.NoExfil {
		refs = append(refs, ports.DetectorRef{Name: DetectorExfil, Version: builtinVersion,
			Detections: []domain.DetectionID{IDExfilURL},
			Directions: []domain.Direction{domain.DirectionResponse}})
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
	case name == DetectorExfil && !b.NoExfil:
		return ports.DetectResult{Detections: DetectExfil(string(c.Body), splitList(c.Attributes[AttrAllowedRenderDomains]))}, nil
	case name == DetectorPackages && b.Packages != nil:
		return ports.DetectResult{Detections: b.Packages.Detect(ctx, string(c.Body))}, nil
	}
	return ports.DetectResult{}, fmt.Errorf("no built-in detector %q", name)
}

// MultiDetectors joins detector runners. On a name clash the first runner wins.
type MultiDetectors []ports.DetectorRunner

// Detectors implements ports.DetectorRunner.
func (m MultiDetectors) Detectors() []ports.DetectorRef {
	seen := map[string]bool{}
	var out []ports.DetectorRef
	for _, r := range m {
		for _, ref := range r.Detectors() {
			if !seen[ref.Name] {
				seen[ref.Name] = true
				out = append(out, ref)
			}
		}
	}
	return out
}

// Detect implements ports.DetectorRunner.
func (m MultiDetectors) Detect(ctx context.Context, name string, c domain.Content) (ports.DetectResult, error) {
	for _, r := range m {
		for _, ref := range r.Detectors() {
			if ref.Name == name {
				return r.Detect(ctx, name, c)
			}
		}
	}
	return ports.DetectResult{}, fmt.Errorf("no detector %q", name)
}

func splitList(s string) []string {
	var out []string
	for _, t := range strings.Split(s, ",") {
		if t = strings.TrimSpace(t); t != "" {
			out = append(out, t)
		}
	}
	return out
}
