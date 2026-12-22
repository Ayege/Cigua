package wiring

import (
	"context"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/adapters/outbound/store"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// CoverageFiles name what a configuration is rated against (ADR-0018): the
// deployed plugins file, the plugin index that says which ids each plugin
// covers, and the directory of Bench scorecards. `cigua coverage` and the
// operator's policy review both read them, so they rate the same.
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
	// Probe asks a Detector plugin of the plugins file whether it answers
	// (ProbeDetector, or a stand-in). Nil: nothing is asked, and no
	// configured plugin counts as coverage.
	Probe func(ctx context.Context, sp pluginrt.PluginSpec) (ports.DetectorRef, error)
	// Published returns what the guards say their plugins answered, by
	// plugin name, fresh ones only (kubestate.PluginStatus.Read). A plugin
	// that Probe could not ask, or that did not answer, is rated on its
	// entry here, when it has one: the operator cannot call the chart's
	// plugins, but the guards can. Nil: no claim is read.
	Published func(ctx context.Context) (map[string]ports.DetectorAnswer, error)
	// NoReasoningBinding says the guard runs with -reasoning-bind=false
	// (read from its GET /v1/status, ADR-0074): CG-AG-009 then has no
	// control. False: the guard's default, binding on.
	NoReasoningBinding bool
}

// probeTimeout bounds one plugin's answer in ProbeDetectors.
const probeTimeout = 3 * time.Second

// ProbeDetectors is a CoverageFiles.Probe that dials the plugin and calls
// Describe, as the guard does, within probeTimeout.
func ProbeDetectors(ctx context.Context, sp pluginrt.PluginSpec) (ports.DetectorRef, error) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	return pluginrt.ProbeDetector(ctx, sp)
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
	index, err := readIndex(f.Index)
	if err != nil {
		return in, app.ProtectionConfig{}, err
	}
	pluginrt.MarkAdmission(&cfg, index)
	// The reference scanners ship inside the CLI (cigua scan / ci).
	for _, e := range index {
		if e.Kind == "Scanner" && e.Status == "reference" {
			in.Sources = append(in.Sources, coverageSource(e))
		}
	}
	extractors := 0
	var live []pluginrt.PluginSpec // detectors that decide: shadows never do (ADR-0035)
	for _, p := range cfg.Plugins {
		switch {
		case p.Kind == "Extractor":
			extractors++ // extractors produce text, not detections
		case p.Shadow:
		case p.Kind == "Detector":
			live = append(live, p)
		default:
			// A scanner of the plugins file cannot be asked: it is rated
			// as configured only, unless it is the reference scanner that
			// runs in the CLI. One the index does not list is labelled bring
			// your own, with no ids (ADR-0079).
			listed := false
			for _, e := range index {
				if e.Name != p.Name {
					continue
				}
				listed = true
				if !slices.ContainsFunc(in.Sources, func(s app.CoverageSource) bool { return s.Name == e.ScoredAs }) {
					src := coverageSource(e)
					src.Unverified, src.Acknowledged = true, p.BringYourOwn
					in.Sources = append(in.Sources, src)
				}
			}
			if !listed {
				in.Sources = append(in.Sources, app.CoverageSource{Name: p.Name, Unverified: true, NotAdmitted: p.NotAdmitted, Acknowledged: p.BringYourOwn})
			}
		}
	}
	// Each live detector plugin is asked whether it answers: one that does
	// is rated on what it says (version, detection ids, directions), as the
	// guard counts it; one that does not, or that is not asked, is
	// configured only.
	answers := f.probe(ctx, live)
	for i, p := range live {
		// A plugin the index does not list is rated as a bring-your-own
		// source under its own name (ADR-0079): on what it says, or, when
		// it does not answer, with no ids, so the review still labels it.
		src := app.CoverageSource{Name: p.Name}
		for _, e := range index {
			if e.Name == p.Name {
				src = coverageSource(e)
			}
		}
		src.NotAdmitted, src.Acknowledged = p.NotAdmitted, p.BringYourOwn
		if ref := answers[i]; ref != nil {
			if ref.Version != "" {
				src.Version = ref.Version
			}
			// The guard counts the ids of Describe, not of the index: an
			// upgrade that drops an id no longer covers it.
			src.IDs, src.Directions = ref.Detections, ref.Directions
		} else {
			src.Unverified = true
		}
		in.Sources = append(in.Sources, src)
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
	// ADR-0049); a guard that reports it off has no control for the
	// id.
	if f.NoReasoningBinding {
		in.Unresolved["CG-AG-009"] = "the guard runs with -reasoning-bind=false: encrypted reasoning items are not bound"
	} else {
		in.Deterministic["CG-AG-009"] = "reasoning binding (guard)"
	}
	// The guard reports provider-held history to a profile that lists it.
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
	pc := protectionConfig(b)
	pc.Sources, pc.Catalog = in.Sources, in.Catalog
	return in, pc, nil
}

// probe asks every plugin of specs at once; the answer at i is nil for a
// plugin that did not answer, and for all of them when f.Probe is nil. A
// plugin that did not answer the probe is rated on what a guard published
// for it (f.Published), when that is fresh: the probe, when it answers,
// always wins.
func (f CoverageFiles) probe(ctx context.Context, specs []pluginrt.PluginSpec) []*ports.DetectorRef {
	out := make([]*ports.DetectorRef, len(specs))
	if f.Probe != nil {
		var wg sync.WaitGroup
		for i, sp := range specs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if ref, err := f.Probe(ctx, sp); err == nil {
					out[i] = &ref
				}
			}()
		}
		wg.Wait()
	}
	if f.Published == nil || !slices.Contains(out, nil) {
		return out
	}
	claims, err := f.Published(ctx)
	if err != nil {
		slog.Warn("the guards' report of their detector plugins could not be read: plugins the review cannot ask are rated as configured", "err", err)
		return out
	}
	for i, sp := range specs {
		if c, ok := claims[sp.Name]; ok && out[i] == nil && len(c.Ref.Detections) > 0 {
			ref := c.Ref
			ref.Name = sp.Name
			out[i] = &ref
		}
	}
	return out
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

// readIndex reads the plugin index at path; nil, and no error, when path
// is empty (none found).
func readIndex(path string) ([]pluginrt.IndexEntry, error) {
	if path == "" {
		return nil, nil
	}
	return pluginrt.LoadIndex(path)
}

// coverageSource turns a plugin index entry into a coverage source, named as
// in its Bench scorecards.
func coverageSource(e pluginrt.IndexEntry) app.CoverageSource {
	src := app.CoverageSource{Name: e.ScoredAs, Version: e.Version}
	if e.Status == pluginrt.StatusRejected {
		src.NotAdmitted = pluginrt.NotAdmitted([]pluginrt.IndexEntry{e}, e.Name)
	}
	if !e.ReadsReportFloor {
		src.ReportsFrom = e.ReportsFrom
	}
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
// reference generated from it, do not depend on the working directory.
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
// operator all use it.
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
