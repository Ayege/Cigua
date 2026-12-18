package wiring

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/adapters/outbound/store"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// CoverageFiles name what a configuration is rated against (ADR-0018): the
// deployed plugins file, the plugin index that says which ids each plugin
// covers, and the directory of Bench scorecards. `cigua coverage` and the
// operator's policy review (B308) both read them, so they rate the same.
type CoverageFiles struct {
	// Plugins is the deployed plugins file (detectors, scanners,
	// extractors). Empty: a default file in the working directory, else the
	// built-in reference scanners (pluginrt.ResolveConfig).
	Plugins string
	// Index is the plugin index. Empty: no plugin is resolved, so only the
	// built-in detectors count.
	Index string
	// Scorecards is the Bench scorecards directory. Empty: nothing is
	// measured.
	Scorecards string
}

// Inputs returns what b is rated with: the coverage input without its
// profile (the detectors and scanners that run, their scorecards, the
// controls b makes deterministic, the ids that cannot be covered as
// configured), and b in domain form for the protection review
// (app.ReviewConfig). Set Profile on the input before app.ComputeCoverage.
// It implements k8s.PolicyReviewer.
func (f CoverageFiles) Inputs(ctx context.Context, b *v1alpha1.Bundle) (app.CoverageInput, app.ProtectionConfig, error) {
	in := app.CoverageInput{Catalog: catalog.Default(), Targets: catalog.Targets(),
		Deterministic: map[domain.DetectionID]string{}, Unresolved: map[domain.DetectionID]string{}}
	// Built-in rules always run in the guard.
	in.Sources = app.DetectorSources(BuiltinDetectors("").Detectors())
	// Deployed plugins, resolved through the index.
	cfg, _, err := pluginrt.ResolveConfig(f.Plugins)
	if err != nil {
		return in, app.ProtectionConfig{}, err
	}
	var index []pluginrt.IndexEntry
	if f.Index != "" {
		if index, err = pluginrt.LoadIndex(f.Index); err != nil {
			return in, app.ProtectionConfig{}, err
		}
	}
	// The reference scanners ship inside the CLI (cigua scan / ci).
	for _, e := range index {
		if e.Kind == "Scanner" && e.Status == "reference" {
			in.Sources = append(in.Sources, coverageSource(e))
		}
	}
	extractors := 0
	for _, p := range cfg.Plugins {
		if p.Kind == "Extractor" {
			extractors++ // extractors produce text, not detections
			continue
		}
		if p.Shadow {
			continue // a shadow detector never decides (ADR-0035, B448)
		}
		for _, e := range index {
			if e.Name == p.Name {
				in.Sources = append(in.Sources, coverageSource(e))
			}
		}
	}
	if extractors == 0 {
		for _, id := range []domain.DetectionID{app.IDMediaInjection, app.IDHiddenText, app.IDSensitiveInFile} {
			in.Unresolved[id] = "no Extractor plugin configured: media parts are not inspected"
		}
	}
	// Deterministic controls from the configuration.
	if len(b.AgentPolicies) > 0 {
		for _, id := range []domain.DetectionID{"CG-AG-002", "CG-AG-004", "CG-AG-005"} {
			in.Deterministic[id] = "policy (AgentPolicy)"
		}
		in.Deterministic["CG-AG-001"] = "flow (ADR-0016)"
	}
	// The guard binds encrypted reasoning items by default (-reasoning-bind,
	// B208, ADR-0049).
	in.Deterministic["CG-AG-009"] = "reasoning binding (guard)"
	// The guard reports provider-held history to a profile that lists it
	// (B25).
	in.Deterministic[domain.DetectionProviderHistory] = "provider-held history (guard)"
	for _, gp := range b.GatewayPolicies {
		if gp.Spec.MCPAuth != nil {
			in.Deterministic["CG-AG-008"] = "mcp-auth (OAuth 2.1)"
		}
	}
	if len(b.ScanPolicies) > 0 {
		in.Deterministic["CG-SC-003"] = "admission (signature verification)"
	}
	if f.Scorecards != "" {
		if in.Scorecards, err = (store.Scorecards{Dir: f.Scorecards}).List(ctx); err != nil {
			return in, app.ProtectionConfig{}, err
		}
	}
	return in, protectionConfig(b), nil
}

// protectionConfig converts a configuration for app.ReviewConfig. An object
// that does not convert is reviewed as unloadable.
func protectionConfig(b *v1alpha1.Bundle) app.ProtectionConfig {
	var c app.ProtectionConfig
	for _, p := range b.AgentPolicies {
		if dp, err := p.ToDomain(); err != nil {
			c.Unloadable = append(c.Unloadable, app.UnloadableObject{Kind: "AgentPolicy", Name: p.Name, Err: err})
		} else {
			c.Agents = append(c.Agents, dp)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(b.Profiles)) {
		if dp, err := b.Profiles[name].ToDomain(); err != nil {
			c.Unloadable = append(c.Unloadable, app.UnloadableObject{Kind: "SecurityProfile", Name: name, Err: err})
		} else {
			c.Profiles = append(c.Profiles, dp)
		}
	}
	for _, g := range b.GatewayPolicies {
		c.Routes = append(c.Routes, g.ToDomain())
	}
	return c
}

// coverageSource turns a plugin index entry into a coverage source, named as
// in its Bench scorecards.
func coverageSource(e pluginrt.IndexEntry) app.CoverageSource {
	src := app.CoverageSource{Name: e.ScoredAs, Version: e.Version}
	for _, id := range e.Detections {
		src.IDs = append(src.IDs, domain.DetectionID(id))
	}
	return src
}

// imageRoot is where the Cigua image keeps its copies of the plugin index
// and the Bench scorecards (Dockerfile). The lookups read imageDir, which
// tests point elsewhere.
const imageRoot = "/usr/share/cigua"

var imageDir = imageRoot

// PluginIndexDefault and ScorecardDirDefault state the lookups of
// PluginIndexPath and ScorecardDir for flag help. A flag with such a default
// is left empty and resolved when it is used, so its help, and the
// reference generated from it, do not depend on the working directory
// (B453).
const (
	PluginIndexDefault  = "plugins/index.yaml in the working directory, else the image's " + imageRoot + "/plugins/index.yaml"
	ScorecardDirDefault = "$CIGUA_SCORECARDS, else bench/scorecards in the working directory, else the image's " + imageRoot + "/scorecards"
)

// PluginIndexPath returns explicit, as given, else the plugin index to read
// by default: the repository's plugins/index.yaml in the working directory,
// else the copy in the Cigua image, else "" (none).
func PluginIndexPath(explicit string) string {
	return lookup(explicit, false, filepath.Join("plugins", "index.yaml"), filepath.Join(imageDir, "plugins", "index.yaml"))
}

// ScorecardDir returns explicit, as given, else the first Bench scorecards
// directory found: $CIGUA_SCORECARDS, bench/scorecards in the working
// directory, the copy in the Cigua image; "" when there is none. It looks
// where PluginIndexPath does, in the same order, so the scorecards come from
// where the index does; the CLI (coverage, ci, ui), the guard and the
// operator all use it (B458).
func ScorecardDir(explicit string) string {
	return lookup(explicit, true, os.Getenv("CIGUA_SCORECARDS"), filepath.Join("bench", "scorecards"), filepath.Join(imageDir, "scorecards"))
}

// lookup returns explicit, as given, else the first candidate that exists (a
// directory when dir is set); "" when none does.
func lookup(explicit string, dir bool, candidates ...string) string {
	if explicit != "" {
		return explicit
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); c != "" && err == nil && (!dir || st.IsDir()) { // #nosec G703 -- operator-chosen paths, only stat
			return c
		}
	}
	return ""
}
