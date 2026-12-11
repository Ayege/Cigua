package main

import (
	"context"
	"flag"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/opa"
	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/adapters/outbound/sys"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/internal/wiring"
)

func init() { registry = append(registry, scanCommands) }

func scanCommands() []cli.Command {
	return []cli.Command{
		{Name: "scan", Summary: "scan paths: MCP configs, Agent Skills, AGENTS.md, prompts, model files", Run: runScan},
		{Name: "ci", Summary: "scan for CI: table + SARIF + GitHub step summary, exit 1 on gate failure", Run: runCI},
	}
}

type scanFlags struct {
	profile, plugins, format, output, kind string
	policy                                 policyFlags
	noFail                                 bool
}

func (s *scanFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&s.profile, "profile", "", "SecurityProfile YAML `FILE` (default: built-in default profile)")
	fs.StringVar(&s.plugins, "plugins", "", "plugins `FILE` (default: .cigua/plugins.yaml or built-in scanners)")
	s.policy.register(fs)
	fs.StringVar(&s.kind, "kind", "path", "target `KIND`: path (files) or endpoint (URL for red-team scanners such as garak)")
}

// policyFlags are the policy directories and how they are trusted
// (ADR-0045): each --policy-dir must carry a bundle.dsse that a --policy-key
// verifies, unless --allow-unsigned-policy.
type policyFlags struct {
	dirs, keys    cli.StringList
	allowUnsigned bool
}

func (p *policyFlags) register(fs *flag.FlagSet) {
	fs.Var(&p.dirs, "policy-dir", "extra Rego directory `DIR`, e.g. custom rules, signed with cigua policy sign (repeatable)")
	fs.Var(&p.keys, "policy-key", "public key PEM `FILE` trusted to sign --policy-dir bundles (repeatable)")
	fs.BoolVar(&p.allowUnsigned, "allow-unsigned-policy", false, "load a --policy-dir without a verified signature (local development; reported as coverage gap CG-POS-027)")
}

// load loads the embedded bundle and the directories; each one that runs
// unsigned is reported on stderr as a coverage gap.
func (p policyFlags) load(env *cli.Env) (*opa.Decider, error) {
	d, err := wiring.LoadPolicy(p.dirs, wiring.PolicyTrust{Keys: p.keys, AllowUnsigned: p.allowUnsigned})
	if err != nil {
		return nil, err
	}
	for _, f := range wiring.PolicyGaps(d.Bundles()) {
		fmt.Fprintf(env.Err, "WARNING: %s (%s)\n", f.Message, f.DetectionID)
	}
	return d, nil
}

// scanEngine wires the ScanArtifact use case.
func scanEngine(env *cli.Env, pluginsFile string, policy policyFlags) (*app.ScanArtifact, string, error) {
	cfg, source, err := pluginrt.ResolveConfig(pluginsFile)
	if err != nil {
		return nil, "", err
	}
	scanners, err := pluginrt.NewProcessScanners(cfg.OfKind("Scanner"))
	if err != nil {
		return nil, "", err
	}
	pol, err := policy.load(env)
	if err != nil {
		return nil, "", err
	}
	return &app.ScanArtifact{Scanners: scanners, Policy: pol, Catalog: env.Catalog, Clock: sys.Clock{}, IDs: sys.IDGen{}}, source, nil
}

// scanAll scans every path; the result passes only if every path passes.
func scanAll(ctx context.Context, uc *app.ScanArtifact, p domain.Profile, paths []string, kind ...string) (findings []domain.Finding, passed bool, reasons []string, err error) {
	k := "path"
	if len(kind) > 0 && kind[0] != "" {
		k = kind[0]
	}
	return scanFetched(ctx, uc, p, paths, k, resolveArtifact)
}

// fetchFunc turns a path or registry reference into a local artifact and the
// function that removes what it fetched (resolveArtifact).
type fetchFunc func(ctx context.Context, ref string) (ports.Artifact, func(), error)

// scanFetched is scanAll with the fetch step given. A registry reference
// (hf://, oci://, ...) is scanned from its local copy, and its findings name
// the reference (ScanTarget.Origin), not the temporary path.
func scanFetched(ctx context.Context, uc *app.ScanArtifact, p domain.Profile, paths []string, k string, fetch fetchFunc) (findings []domain.Finding, passed bool, reasons []string, err error) {
	passed = true
	for _, path := range paths {
		target, release := ports.ScanTarget{Kind: k, Ref: path}, func() {}
		if k == "path" {
			art, done, err := fetch(ctx, path)
			if err != nil {
				return nil, false, nil, err
			}
			target.Ref, release = art.Path, done
			if art.Ref != art.Path {
				target.Origin = art.Ref
			}
		}
		rep, err := uc.Scan(ctx, p, target)
		release()
		if err != nil {
			return nil, false, nil, err
		}
		findings = append(findings, rep.Findings...)
		if !rep.Passed {
			passed = false
		}
		said := map[string]bool{}
		for _, s := range slices.Sorted(maps.Keys(rep.FailedScanners)) {
			reasons = append(reasons, fmt.Sprintf("scanner %s failed on %s: %s", s, path, rep.FailedScanners[s]))
			// The gate's own "scanner X failed" says the same without the
			// path and cause, so it is not repeated (B133).
			said[fmt.Sprintf("scanner %s failed", s)] = true
		}
		for _, r := range rep.Reasons {
			if !said[r] {
				reasons = append(reasons, r)
			}
		}
	}
	return findings, passed, dedupe(reasons), nil
}

func runScan(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "scan")
	var sf scanFlags
	sf.register(fs)
	fs.StringVar(&sf.format, "format", "table", "output `FORMAT`: "+strings.Join(cli.FindingFormats, "|"))
	fs.StringVar(&sf.output, "o", "", "write findings to `FILE` instead of stdout")
	fs.BoolVar(&sf.noFail, "no-fail", false, "always exit 0 (report only)")
	paths, err := cli.Parse(fs, args)
	if err != nil {
		return 2
	}
	if len(paths) == 0 {
		paths = []string{"."}
	}
	// Refused before the scan, as posture and inventory do (B462).
	if err := cli.CheckFormat(sf.format, cli.FindingFormats); err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	profile, err := cli.LoadProfile(sf.profile)
	if err != nil {
		fmt.Fprintln(env.Err, "profile:", err)
		return 2
	}
	uc, _, err := scanEngine(env, sf.plugins, sf.policy)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	findings, passed, reasons, err := scanAll(ctx, uc, profile, paths, sf.kind)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	if err := cli.WriteFindings(env, sf.format, sf.output, visible(findings)); err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	if !passed {
		fmt.Fprintf(env.Err, "\nGate FAILED (profile %s, fail on %s):\n", profile.Name, profile.FailOn)
		for _, r := range reasons {
			fmt.Fprintln(env.Err, "  -", r)
		}
		if !sf.noFail {
			return 1
		}
	}
	return 0
}

func runCI(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "ci")
	var sf scanFlags
	sf.register(fs)
	sarifPath := fs.String("sarif", "cigua.sarif", "SARIF output `FILE` for code scanning (empty to skip)")
	ocsfPath := fs.String("ocsf", "", "also write OCSF JSON lines to `FILE`")
	var cov coverageOpts
	cov.registerShared(fs)
	fs.StringVar(&cov.require, "require-coverage", "", "fail when an id at or above this `SEVERITY` has no detector or control (ADR-0018)")
	paths, err := cli.Parse(fs, args)
	if err != nil {
		return 2
	}
	if len(paths) == 0 {
		paths = []string{"."}
	}
	profile, err := cli.LoadProfile(sf.profile)
	if err != nil {
		fmt.Fprintln(env.Err, "profile:", err)
		return 2
	}
	uc, source, err := scanEngine(env, sf.plugins, sf.policy)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	findings, passed, reasons, err := scanAll(ctx, uc, profile, paths)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	fmt.Fprintf(env.Out, "Cigua %s | profile %s | plugins %s | fail on %s\n\n", env.Version, profile.Name, source, profile.FailOn)
	if err := cli.WriteFindings(env, "table", "", visible(findings)); err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	if *sarifPath != "" {
		if err := cli.WriteFindings(env, "sarif", *sarifPath, visible(findings)); err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
	}
	if *ocsfPath != "" {
		if err := cli.WriteFindings(env, "ocsf", *ocsfPath, findings); err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
	}
	writeStepSummary(env, profile, findings, passed, reasons)
	if cov.require != "" {
		cov.plugins, cov.profile = sf.plugins, sf.profile
		rep, err := coverageReport(ctx, env, cov)
		if err != nil {
			fmt.Fprintln(env.Err, "coverage:", err)
			return 2
		}
		if rc := requireCoverage(env, rep, cov.require); rc != 0 {
			return rc
		}
	}
	if !passed {
		fmt.Fprintln(env.Out, "\nRESULT: FAIL")
		for _, r := range reasons {
			fmt.Fprintln(env.Out, "  -", r)
		}
		return 1
	}
	fmt.Fprintln(env.Out, "\nRESULT: PASS")
	return 0
}

// visible hides info-level inventory findings from human-facing output.
func visible(fs []domain.Finding) []domain.Finding {
	out := make([]domain.Finding, 0, len(fs))
	for _, f := range fs {
		if f.Severity > domain.SeverityInfo {
			out = append(out, f)
		}
	}
	return out
}

func writeStepSummary(env *cli.Env, p domain.Profile, fs []domain.Finding, passed bool, reasons []string) {
	path := env.Getenv("GITHUB_STEP_SUMMARY")
	if path == "" {
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- path set by GitHub Actions
	if err != nil {
		return
	}
	defer f.Close()
	status := "✅ passed"
	if !passed {
		status = "❌ failed"
	}
	counts := map[domain.Severity]int{}
	for _, x := range visible(fs) {
		counts[x.Severity]++
	}
	fmt.Fprintf(f, "## Cigua scan %s\n\nProfile `%s`, fail on `%s`.\n\n| Critical | High | Medium | Low |\n|---|---|---|---|\n| %d | %d | %d | %d |\n\n",
		status, p.Name, p.FailOn, counts[domain.SeverityCritical], counts[domain.SeverityHigh], counts[domain.SeverityMedium], counts[domain.SeverityLow])
	if len(reasons) > 0 {
		fmt.Fprintf(f, "<details><summary>Gate reasons</summary>\n\n- %s\n\n</details>\n", strings.Join(reasons, "\n- "))
	}
}

func dedupe(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}
