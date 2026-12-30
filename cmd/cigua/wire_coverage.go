package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/present/table"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/internal/wiring"
	"github.com/ayege/cigua/sdk/go/scanapi"
)

func init() { registry = append(registry, coverageCommands) }

func coverageCommands() []cli.Command {
	return []cli.Command{{Name: "coverage", Summary: "show, per detection id, whether a deterministic control or a measured detector covers it (ADR-0018)", Run: runCoverage}}
}

type coverageOpts struct {
	config, profile, plugins, index, bench, require string
	// probe asks each Detector plugin of the plugins file whether it
	// answers.
	probe bool
	// scanAPI is the guard whose GET /v1/status says which profile it runs
	// for routes that name none (ADR-0074); guard is what was read
	// from it, or assumed without it.
	scanAPI string
	guard   guardSettings
}

// guardSettings are the guard's settings a coverage report depends on:
// read from its GET /v1/status, or assumed (ADR-0074).
type guardSettings struct {
	// Source is "scan-api" when read from the guard, "assumed" otherwise.
	Source         string `json:"source"`
	DefaultProfile string `json:"default_profile"`
	// ReasoningBind is -reasoning-bind: CG-AG-009 is deterministic only
	// while it is on.
	ReasoningBind bool `json:"reasoning_bind"`
}

// assumedGuard is what a report without --scan-api assumes: the guard's
// defaults.
var assumedGuard = guardSettings{Source: "assumed", DefaultProfile: "default", ReasoningBind: true}

// readGuard reads the guard's settings from its GET /v1/status with a
// query key (CIGUA_QUERY_KEY), else an approver key (CIGUA_APPROVER_KEY).
// Without api it returns assumedGuard.
func readGuard(ctx context.Context, env *cli.Env, api string) (guardSettings, error) {
	if api == "" {
		return assumedGuard, nil
	}
	// The generated client: https, or http to loopback only, and no
	// redirect, so the key goes nowhere but api.
	opts := []scanapi.Option{scanapi.WithAPIKey(firstKey(env, "CIGUA_QUERY_KEY", "CIGUA_APPROVER_KEY"))}
	if allowInsecureHTTP(env) {
		opts = append(opts, scanapi.WithInsecureHTTP())
	}
	c, err := scanapi.New(api, opts...)
	if err != nil {
		return guardSettings{}, fmt.Errorf("--scan-api: %w", err)
	}
	st, err := c.DeploymentStatus(ctx)
	if err != nil {
		return guardSettings{}, fmt.Errorf("--scan-api: the guard's status (GET /v1/status needs a query or approver key in CIGUA_QUERY_KEY or CIGUA_APPROVER_KEY): %w", err)
	}
	g, err := guardSettingsOf(st)
	if err != nil {
		return guardSettings{}, fmt.Errorf("--scan-api: %w", err)
	}
	return g, nil
}

// guardSettingsOf takes from the guard's status what a coverage report
// depends on: the one reading of it, for `cigua coverage --scan-api` and the
// console.
func guardSettingsOf(st *scanapi.DeploymentStatus) (guardSettings, error) {
	if st.DefaultProfile == "" {
		return guardSettings{}, errors.New("the guard's status names no default profile")
	}
	return guardSettings{Source: "scan-api", DefaultProfile: st.DefaultProfile, ReasoningBind: st.ReasoningBind}, nil
}

// rate applies the settings to what coverage is rated with: CG-AG-009 has a
// control only while the guard binds reasoning items.
func (g guardSettings) rate(f *wiring.CoverageFiles) { f.NoReasoningBinding = !g.ReasoningBind }

type stringVarer interface {
	StringVar(*string, string, string, string)
}

func (o *coverageOpts) register(fs stringVarer) {
	fs.StringVar(&o.profile, "profile", "", "SecurityProfile YAML `FILE` or name in --config (default profile when empty)")
	fs.StringVar(&o.plugins, "plugins", "", "deployed plugins `FILE` (detectors, scanners, extractors)")
	o.registerShared(fs)
}

// registerShared registers the flags that do not clash with scan flags.
func (o *coverageOpts) registerShared(fs stringVarer) {
	fs.StringVar(&o.config, "config", "", "`DIR` of SecurityProfile/AgentPolicy/GatewayPolicy YAML (deterministic controls)")
	fs.StringVar(&o.index, "plugin-index", "", "plugin index `FILE` with the ids each plugin covers (default "+wiring.PluginIndexDefault+")")
	fs.StringVar(&o.bench, "bench", "", "`DIR` of Bench scorecards (default "+wiring.ScorecardDirDefault+")")
}

func runCoverage(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "coverage")
	var o coverageOpts
	o.register(fs)
	format := fs.String("format", "table", "`FORMAT`: table|json")
	fs.StringVar(&o.require, "require", "", "exit 1 when an id at or above this `SEVERITY` is not covered (critical|high|medium)")
	fs.BoolVar(&o.probe, "probe", false, "ask each Detector plugin of --plugins to describe itself: one that does not answer is rated as configured only")
	fs.StringVar(&o.scanAPI, "scan-api", "", "cigua-guard Scan API `URL`: read the default profile the guard runs and whether it binds reasoning items from its GET /v1/status (key: CIGUA_QUERY_KEY, else CIGUA_APPROVER_KEY); without it the profile named default and -reasoning-bind on are assumed")
	if err := cli.ParseFlags(fs, args); err != nil {
		return 2
	}
	var err error
	if o.guard, err = readGuard(ctx, env, o.scanAPI); err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	rep, err := coverageReport(ctx, env, o)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	if *format == "json" {
		enc := json.NewEncoder(env.Out)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"rows": rep.Rows, "counts": rep.Counts(), "findings": rep.Findings, "guard": o.guard})
	} else {
		printCoverage(env, rep)
		printGuard(env, o)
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
			if r.BringYourOwn != "" {
				who += " (bring your own)"
			}
		}
		if r.Suite != "" {
			suite, rec, fpr = r.Suite, table.Rate(r.Recall, !r.NoRecall), table.Rate(r.FPR, !r.NoFPR)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.ID, r.Severity, r.Status, dash(who), suite, rec, fpr, r.Reason)
	}
	_ = tw.Flush()
	c := rep.Counts()
	fmt.Fprintf(env.Out, "\n%d deterministic, %d covered, %d below target, %d not covered. Nothing is shown as protected without evidence (ADR-0018).\n",
		c[app.CovDeterministic], c[app.CovCovered], c[app.CovBelowTarget], c[app.CovNotCovered])
	if n := c[app.CovConfigured]; n > 0 {
		fmt.Fprintf(env.Out, "%d more are configured only: a plugin that is not known to answer is no coverage (pass --probe to ask the Detector plugins).\n", n)
	}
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
	printBringYourOwn(env, rep.Findings)
}

// printBringYourOwn lists the CG-POS-030 findings: each detector Cigua
// does not admit, with why (ADR-0079).
func printBringYourOwn(env *cli.Env, fs []domain.Finding) {
	first := true
	for _, f := range fs {
		if f.DetectionID != app.IDBringYourOwn {
			continue
		}
		if first {
			fmt.Fprintf(env.Out, "\nBring-your-own detectors (%s): the operator's choice, not shipped, signed or scored by Cigua (ADR-0079):\n", app.IDBringYourOwn)
			first = false
		}
		state := "not acknowledged (bringYourOwn on its plugins-file entry records the choice)"
		if a := f.Attributes["acknowledged"]; a != "" {
			state = "acknowledged: " + a
		}
		fmt.Fprintf(env.Out, "  %s %s: %s; %s\n", f.Severity, f.Resource.Name, f.Attributes["reason"], state)
	}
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

// printGuard says which guard settings the report used, and whether they
// were read from the guard or assumed.
func printGuard(env *cli.Env, o coverageOpts) {
	prof := "default profile " + o.guard.DefaultProfile
	if o.profile != "" {
		prof = "profile " + o.profile + " (--profile)"
	}
	if o.guard.ReasoningBind {
		prof += ", reasoning binding on (CG-AG-009 deterministic)"
	} else {
		prof += ", reasoning binding off (-reasoning-bind=false: CG-AG-009 not covered)"
	}
	if o.guard.Source == "scan-api" {
		fmt.Fprintf(env.Out, "\nGuard settings read from the guard (GET /v1/status): %s.\n", prof)
		return
	}
	fmt.Fprintf(env.Out, "\nGuard settings assumed, not read: %s. Pass --scan-api URL to read them from the guard.\n", prof)
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// coverageReport rates the profile against the configuration directory, the
// deployed plugins and the scorecards, and reviews the configuration for
// settings that weaken protection (CG-POS-028), as the console shows them on
// the agent and route pages and the operator publishes them. Warnings
// about the --config files go to env.Err.
func coverageReport(ctx context.Context, env *cli.Env, o coverageOpts) (app.CoverageReport, error) {
	bundle, err := v1alpha1.LoadDir(o.config)
	if err != nil {
		return app.CoverageReport{}, err
	}
	cli.Warn(env, bundle.Warnings...)
	gs := o.guard
	if gs.Source == "" {
		gs = assumedGuard
	}
	// The profile: --profile, else the one the guard runs for routes that
	// name none, as the guard resolves it: that name in --config, or the
	// built-in profile when the name is default and --config has none.
	profile := domain.DefaultProfile()
	name := o.profile
	if name == "" {
		name = gs.DefaultProfile
	}
	if p, ok := bundle.Profiles[name]; ok {
		if profile, err = p.ToDomain(); err != nil {
			return app.CoverageReport{}, err
		}
	} else if o.profile != "" {
		if profile, err = cli.LoadProfile(o.profile); err != nil {
			return app.CoverageReport{}, err
		}
	} else if name != "default" {
		return app.CoverageReport{}, fmt.Errorf("the guard runs default profile %q, which --config does not hold: pass the guard's configuration directory", name)
	}
	files := wiring.CoverageFiles{Plugins: o.plugins, Index: wiring.PluginIndexPath(o.index), Scorecards: wiring.ScorecardDir(o.bench)}
	gs.rate(&files)
	if o.probe {
		files.Probe = wiring.ProbeDetectors
	}
	in, protection, err := files.Inputs(ctx, bundle)
	if err != nil {
		return app.CoverageReport{}, err
	}
	in.Profile = profile
	rep := app.ComputeCoverage(in)
	rep.Findings = append(rep.Findings, app.ReviewConfig(protection)...)
	return rep, nil
}
