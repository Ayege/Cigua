package main

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/adapters/outbound/store"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/internal/wiring"
)

func init() { registry = append(registry, coverageCommands) }

func coverageCommands() []cli.Command {
	return []cli.Command{{Name: "coverage", Summary: "show, per detection id, whether a deterministic control or a measured detector covers it (ADR-0018)", Run: runCoverage}}
}

type coverageOpts struct {
	config, profile, plugins, index, bench, require string
}

type stringVarer interface {
	StringVar(*string, string, string, string)
}

func (o *coverageOpts) register(fs stringVarer) {
	fs.StringVar(&o.profile, "profile", "", "SecurityProfile YAML or name in --config (default profile when empty)")
	fs.StringVar(&o.plugins, "plugins", "", "deployed plugins file (detectors, scanners, extractors)")
	o.registerShared(fs)
}

// registerShared registers the flags that do not clash with scan flags.
func (o *coverageOpts) registerShared(fs stringVarer) {
	fs.StringVar(&o.config, "config", "", "directory of SecurityProfile/AgentPolicy/GatewayPolicy YAML (deterministic controls)")
	fs.StringVar(&o.index, "plugin-index", coverageIndex(), "plugin index with the ids each plugin covers")
	fs.StringVar(&o.bench, "bench", defaultBench(), "directory of Bench scorecards")
}

func coverageIndex() string {
	if _, err := os.Stat(filepath.Join("plugins", "index.yaml")); err == nil {
		return filepath.Join("plugins", "index.yaml")
	}
	return ""
}

func defaultBench() string {
	for _, d := range []string{os.Getenv("CIGUA_SCORECARDS"), filepath.Join("bench", "scorecards"), "/usr/share/cigua/scorecards"} {
		if st, err := os.Stat(d); d != "" && err == nil && st.IsDir() { // #nosec G703 -- operator-chosen directory, only stat
			return d
		}
	}
	return ""
}

func runCoverage(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "coverage")
	var o coverageOpts
	o.register(fs)
	format := fs.String("format", "table", "table|json")
	fs.StringVar(&o.require, "require", "", "exit 1 when an id at or above this severity is not covered (critical|high|medium)")
	if _, err := cli.Parse(fs, args); err != nil {
		return 2
	}
	rep, err := coverageReport(ctx, o)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	if *format == "json" {
		enc := json.NewEncoder(env.Out)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"rows": rep.Rows, "counts": rep.Counts(), "findings": rep.Findings})
	} else {
		printCoverage(env, rep)
	}
	return requireCoverage(env, rep, o.require)
}

// requireCoverage fails when an id at or above sev is not covered.
func requireCoverage(env *cli.Env, rep app.CoverageReport, sev string) int {
	if sev == "" {
		return 0
	}
	min, err := domain.ParseSeverity(sev)
	if err != nil {
		fmt.Fprintln(env.Err, "--require:", err)
		return 2
	}
	var gaps []string
	for _, r := range rep.Rows {
		if r.Severity >= min && r.Status == app.CovNotCovered {
			gaps = append(gaps, fmt.Sprintf("%s (%s): %s", r.ID, r.Severity, r.Reason))
		}
	}
	if len(gaps) > 0 {
		fmt.Fprintf(env.Out, "\nCoverage gate FAILED: %d id(s) at or above %s are not covered:\n  - %s\n", len(gaps), min, strings.Join(gaps, "\n  - "))
		return 1
	}
	return 0
}

func printCoverage(env *cli.Env, rep app.CoverageReport) {
	tw := tabwriter.NewWriter(env.Out, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSEVERITY\tSTATUS\tCONTROL / DETECTOR\tSUITE\tRECALL\tFPR\tNOTE")
	for _, r := range rep.Rows {
		who, suite, rec, fpr := r.Control, "-", "-", "-"
		if who == "" {
			who = r.Detector
		}
		if r.Suite != "" {
			suite, rec, fpr = r.Suite, fmt.Sprintf("%.3f", r.Recall), fmt.Sprintf("%.3f", r.FPR)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.ID, r.Severity, r.Status, dash(who), suite, rec, fpr, r.Reason)
	}
	_ = tw.Flush()
	c := rep.Counts()
	fmt.Fprintf(env.Out, "\n%d deterministic, %d covered, %d below target, %d not covered. Nothing is shown as protected without evidence (ADR-0018).\n",
		c[app.CovDeterministic], c[app.CovCovered], c[app.CovBelowTarget], c[app.CovNotCovered])
	if len(rep.Findings) > 0 {
		fmt.Fprintf(env.Out, "%d posture finding(s): ", len(rep.Findings))
		ids := map[string]int{}
		for _, f := range rep.Findings {
			ids[string(f.DetectionID)]++
		}
		keys := make([]string, 0, len(ids))
		for k := range ids {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for i, k := range keys {
			if i > 0 {
				fmt.Fprint(env.Out, ", ")
			}
			fmt.Fprintf(env.Out, "%s x%d", k, ids[k])
		}
		fmt.Fprintln(env.Out)
	}
	printProtection(env, rep.Findings)
}

// printProtection lists the CG-POS-028 findings: each setting that weakens
// an AgentPolicy, route or profile, with its fix.
func printProtection(env *cli.Env, fs []domain.Finding) {
	var risks []domain.Finding
	for _, f := range fs {
		if f.DetectionID == app.IDWeakProtection {
			risks = append(risks, f)
		}
	}
	if len(risks) == 0 {
		return
	}
	sort.SliceStable(risks, func(i, j int) bool { return risks[i].Severity > risks[j].Severity })
	fmt.Fprintf(env.Out, "\nSettings that weaken protection (%s), most severe first:\n", app.IDWeakProtection)
	tw := tabwriter.NewWriter(env.Out, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "SEVERITY\tOBJECT\tSETTING\tRISK\tFIX")
	for _, f := range risks {
		msg := strings.TrimPrefix(f.Message, f.Resource.Kind+" "+f.Resource.Name+": ")
		fmt.Fprintf(tw, "%s\t%s/%s\t%s\t%s\t%s\n", f.Severity, f.Resource.Kind, f.Resource.Name, f.Attributes["setting"], msg, f.Remediation)
	}
	_ = tw.Flush()
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// coverageReport gathers sources, scorecards and deterministic controls.
func coverageReport(ctx context.Context, o coverageOpts) (app.CoverageReport, error) {
	cat := catalog.Default()
	in := app.CoverageInput{Catalog: cat, Profile: domain.DefaultProfile(), Targets: catalog.Targets(),
		Deterministic: map[domain.DetectionID]string{}, Unresolved: map[domain.DetectionID]string{}}
	bundle, err := v1alpha1.LoadDir(o.config)
	if err != nil {
		return app.CoverageReport{}, err
	}
	if o.profile != "" {
		if p, ok := bundle.Profiles[o.profile]; ok {
			if in.Profile, err = p.ToDomain(); err != nil {
				return app.CoverageReport{}, err
			}
		} else if in.Profile, err = cli.LoadProfile(o.profile); err != nil {
			return app.CoverageReport{}, err
		}
	} else if p, ok := bundle.Profiles["default"]; ok {
		if in.Profile, err = p.ToDomain(); err != nil {
			return app.CoverageReport{}, err
		}
	}
	// Built-in rules always run in the guard.
	for _, r := range wiring.BuiltinDetectors("").Detectors() {
		in.Sources = append(in.Sources, app.CoverageSource{Name: r.Name, Version: r.Version, IDs: r.Detections})
	}
	// Deployed plugins, resolved through the index.
	cfg, _, err := pluginrt.ResolveConfig(o.plugins)
	if err != nil {
		return app.CoverageReport{}, err
	}
	var index []pluginrt.IndexEntry
	if o.index != "" {
		if index, err = pluginrt.LoadIndex(o.index); err != nil {
			return app.CoverageReport{}, err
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
	if len(bundle.AgentPolicies) > 0 {
		for _, id := range []domain.DetectionID{"CG-AG-002", "CG-AG-004", "CG-AG-005"} {
			in.Deterministic[id] = "policy (AgentPolicy)"
		}
		in.Deterministic["CG-AG-001"] = "flow (ADR-0016)"
	}
	// The guard binds encrypted reasoning items by default (-reasoning-bind,
	// B208, ADR-0049).
	in.Deterministic["CG-AG-009"] = "reasoning binding (guard)"
	for _, gp := range bundle.GatewayPolicies {
		if gp.Spec.MCPAuth != nil {
			in.Deterministic["CG-AG-008"] = "mcp-auth (OAuth 2.1)"
		}
	}
	if len(bundle.ScanPolicies) > 0 {
		in.Deterministic["CG-SC-003"] = "admission (signature verification)"
	}
	if o.bench != "" {
		if in.Scorecards, err = (store.Scorecards{Dir: o.bench}).List(ctx); err != nil {
			return app.CoverageReport{}, err
		}
	}
	rep := app.ComputeCoverage(in)
	// Settings that weaken protection (CG-POS-028), as the console shows
	// them on the agent and route pages.
	rep.Findings = append(rep.Findings, app.ReviewConfig(protectionConfig(bundle))...)
	return rep, nil
}

// protectionConfig converts a configuration directory for app.ReviewConfig.
// An object that does not convert is reviewed as unloadable.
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
