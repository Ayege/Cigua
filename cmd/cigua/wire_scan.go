package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/gitrev"
	"github.com/ayege/cigua/adapters/outbound/opa"
	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/adapters/outbound/registries"
	"github.com/ayege/cigua/adapters/outbound/sys"
	"github.com/ayege/cigua/adapters/outbound/unreadfiles"
	"github.com/ayege/cigua/adapters/present/sarif"
	"github.com/ayege/cigua/catalog"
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
	accept                                 acceptFlags
	judge                                  judgeFlags
	noFail, noIndicators                   bool
}

func (s *scanFlags) register(fs *flag.FlagSet) {
	s.registerGate(fs)
	fs.StringVar(&s.kind, "kind", "path", "target `KIND`: path (files) or endpoint (URL for red-team scanners such as garak)")
}

func (s *scanFlags) registerIndicators(fs *flag.FlagSet) {
	fs.BoolVar(&s.noIndicators, "no-indicators", false, "do not compare skills with the cached feed of known malicious skills (to measure the rules alone)")
}

// registerGate registers what every scan takes: the profile, the plugins and
// the policy directories.
func (s *scanFlags) registerGate(fs *flag.FlagSet) {
	fs.StringVar(&s.profile, "profile", "", "SecurityProfile YAML `FILE` (default: built-in default profile)")
	fs.StringVar(&s.plugins, "plugins", "", "plugins `FILE` (default: .cigua/plugins.yaml or built-in scanners)")
	s.policy.register(fs)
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
	uc, err := scanEngineFor(env, cfg, policy)
	return uc, source, err
}

// scanEngineFor wires the ScanArtifact use case with a plugins file already
// read.
func scanEngineFor(env *cli.Env, cfg pluginrt.Config, policy policyFlags) (*app.ScanArtifact, error) {
	scanners, err := pluginrt.NewProcessScanners(cfg.OfKind("Scanner"))
	if err != nil {
		return nil, err
	}
	pol, err := policy.load(env)
	if err != nil {
		return nil, err
	}
	return &app.ScanArtifact{Scanners: scanners, Policy: pol, Catalog: env.Catalog, Clock: sys.Clock{}, IDs: sys.IDGen{},
		Unread: unreadfiles.Finder{}, Formats: catalog.ModelFormats(), Indicators: indicatorsFor(env)}, nil
}

// scanned is the result of scanning one or more paths.
type scanned struct {
	findings []domain.Finding
	passed   bool
	reasons  []string
	// waived and waivedIDs are what the profile's rules took out of the gate
	// (app.ScanReport).
	waived, waivedIDs []string
	// marks has one entry per finding, and notes what a presenter says of
	// each by the finding's ID (app.Mark).
	marks []app.Mark
	notes map[string]sarif.Annotation
	// expired and unused are the exceptions that no longer apply, and those
	// that match no finding of any path scanned.
	expired, unused []string
	// scannerFailed is set when a scanner failed on any path.
	scannerFailed bool
	// feed is what the scan says of the feed of known malicious skills.
	feed []string
	// judged is what the LLM pass did on each skill, when it is on.
	judged []judgedSkill
}

// writeWaived says which findings at or above failOn did not fail the gate,
// and why: a rule of the profile, the baseline, an exception or --new-since.
// It names the exceptions that need attention as well.
func (s scanned) writeWaived(w io.Writer) {
	for _, part := range s.parts() {
		fmt.Fprintf(w, "\n%s:\n", part.title)
		for _, x := range part.lines {
			fmt.Fprintln(w, "  -", x)
		}
	}
}

type listing struct {
	title string
	lines []string
}

// parts are the lists that follow a scan's findings, the empty ones left out.
func (s scanned) parts() []listing {
	var out []listing
	for _, l := range []listing{
		{"Known malicious skills", s.feed},
		{"Not failing the gate (a rule of the profile, the baseline, an exception or --new-since)", s.waived},
		{"Exceptions past their date, which do not apply", s.expired},
		{"Exceptions that match no finding, which can be removed", s.unused},
	} {
		if len(l.lines) > 0 {
			out = append(out, l)
		}
	}
	return out
}

// scanAll scans every path; the result passes only if every path passes.
func scanAll(ctx context.Context, uc *app.ScanArtifact, p domain.Profile, paths []string, kind ...string) (scanned, error) {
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
func scanFetched(ctx context.Context, uc *app.ScanArtifact, p domain.Profile, paths []string, k string, fetch fetchFunc) (scanned, error) {
	res := scanned{passed: true, notes: map[string]sarif.Annotation{}}
	unused := map[string]int{}
	for _, path := range paths {
		target, release := ports.ScanTarget{Kind: k, Ref: path}, func() {}
		if k == "path" {
			art, done, err := fetch(ctx, path)
			if err != nil {
				return scanned{}, err
			}
			target.Ref, release = art.Path, done
			// A registry reference is no file of a repository.
			if !registries.IsRemote(path) {
				target.PathPrefix, _ = gitrev.Place(ctx, path)
				target.Cwd, _ = os.Getwd()
			}
			if abs, err := filepath.Abs(art.Path); err == nil {
				target.Root = pluginrt.ReportedPath(abs)
			}
			if art.Ref != art.Path {
				target.Origin = art.Ref
			}
		}
		rep, err := uc.Scan(ctx, p, target)
		release()
		if err != nil {
			return scanned{}, err
		}
		res.findings = append(res.findings, rep.Findings...)
		res.marks = append(res.marks, rep.Marks...)
		res.annotate(uc, rep)
		res.feed = append(res.feed, rep.Notes...)
		res.expired = append(res.expired, rep.Expired...)
		for _, j := range rep.Judged {
			res.judged = append(res.judged, judgedSkill{path: path, SkillJudgment: j})
		}
		for _, u := range rep.Unused {
			unused[u]++
		}
		res.scannerFailed = res.scannerFailed || len(rep.FailedScanners) > 0
		res.waived, res.waivedIDs = append(res.waived, rep.Waived...), append(res.waivedIDs, rep.WaivedIDs...)
		if !rep.Passed {
			res.passed = false
		}
		said := map[string]bool{}
		for _, s := range slices.Sorted(maps.Keys(rep.FailedScanners)) {
			res.reasons = append(res.reasons, fmt.Sprintf("scanner %s failed on %s: %s", s, path, rep.FailedScanners[s]))
			// The gate's own "scanner X failed" says the same without the
			// path and cause, so it is not repeated.
			said[fmt.Sprintf("scanner %s failed", s)] = true
		}
		for _, r := range rep.Reasons {
			if !said[r] {
				res.reasons = append(res.reasons, r)
			}
		}
	}
	res.reasons, res.waived, res.expired, res.feed = dedupe(res.reasons), dedupe(res.waived), dedupe(res.expired), dedupe(res.feed)
	// An exception is unused only when no path used it.
	for _, u := range slices.Sorted(maps.Keys(unused)) {
		if unused[u] == len(paths) {
			res.unused = append(res.unused, u)
		}
	}
	slices.Sort(res.waivedIDs)
	res.waivedIDs = slices.Compact(res.waivedIDs)
	return res, nil
}

// annotate records what a presenter says of each finding of rep: its
// fingerprint, whether it is new when something was accepted ahead of the
// scan, and the exception that covers it.
func (s *scanned) annotate(uc *app.ScanArtifact, rep app.ScanReport) {
	for i, f := range rep.Findings {
		m := rep.Marks[i]
		a := sarif.Annotation{Fingerprint: m.Fingerprint}
		if uc.Known != nil {
			a.State = map[bool]string{true: sarif.StateUnchanged, false: sarif.StateNew}[m.Known != ""]
		}
		if e := m.Exception; e != nil {
			a.Suppression = fmt.Sprintf("exception (owner %s, until %s): %s", e.Owner, e.Expires, e.Reason)
		}
		s.notes[f.ID] = a
	}
}

func runScan(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "scan")
	var sf scanFlags
	sf.register(fs)
	sf.accept.register(fs)
	sf.registerIndicators(fs)
	fs.StringVar(&sf.format, "format", "table", "output `FORMAT`: "+strings.Join(cli.FindingFormats, "|"))
	fs.StringVar(&sf.output, "o", "", "write findings to `FILE` instead of stdout")
	fs.BoolVar(&sf.noFail, "no-fail", false, "always exit 0 (report only)")
	sf.judge.register(fs)
	paths, err := cli.Parse(fs, args)
	if err != nil {
		return 2
	}
	if len(paths) == 0 {
		paths = []string{"."}
	}
	// Refused before the scan, as posture and inventory do.
	if err := cli.CheckFormat(sf.format, cli.FindingFormats); err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	g, err := prepareGate(ctx, env, &sf, paths)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	profile := g.profile
	// The judge is attached after the gate is ready: --new-since scans the
	// base revision with the engine as prepared, and that scan is not sent.
	judge, err := sf.judge.start(env, fs, g.uc)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	res, err := scanAll(ctx, g.uc, profile, paths, sf.kind)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	if err := cli.WriteFindingsWith(env, sf.format, sf.output, visible(res.findings), res.notes); err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	g.writeNotes(env.Err)
	res.writeWaived(env.Err)
	judge.summary(env.Err, res.judged)
	if err := judge.writeReport(res.judged); err != nil {
		fmt.Fprintln(env.Err, "judge report:", err)
		return 2
	}
	if !res.passed {
		fmt.Fprintf(env.Err, "\nGate FAILED (profile %s, fail on %s):\n", profile.Name, profile.FailOn)
		for _, r := range res.reasons {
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
	sf.accept.register(fs)
	sf.registerIndicators(fs)
	sarifPath := fs.String("sarif", "cigua.sarif", "SARIF output `FILE` for code scanning (empty to skip)")
	ocsfPath := fs.String("ocsf", "", "also write OCSF JSON lines to `FILE`")
	var cov coverageOpts
	cov.registerShared(fs)
	fs.StringVar(&cov.require, "require-coverage", "", "fail when an id at or above this `SEVERITY` has no detector or control (ADR-0018)")
	sf.judge.register(fs)
	paths, err := cli.Parse(fs, args)
	if err != nil {
		return 2
	}
	if len(paths) == 0 {
		paths = []string{"."}
	}
	g, err := prepareGate(ctx, env, &sf, paths)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	profile := g.profile
	judge, err := sf.judge.start(env, fs, g.uc)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	res, err := scanAll(ctx, g.uc, profile, paths)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	fmt.Fprintf(env.Out, "Cigua %s | profile %s | plugins %s | fail on %s\n\n", env.Version, profile.Name, g.source, profile.FailOn)
	if err := cli.WriteFindings(env, "table", "", visible(res.findings)); err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	if *sarifPath != "" {
		if err := cli.WriteFindingsWith(env, "sarif", *sarifPath, visible(res.findings), res.notes); err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
	}
	if *ocsfPath != "" {
		if err := cli.WriteFindings(env, "ocsf", *ocsfPath, res.findings); err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
	}
	g.writeNotes(env.Out)
	res.writeWaived(env.Out)
	judge.summary(env.Out, res.judged)
	if err := judge.writeReport(res.judged); err != nil {
		fmt.Fprintln(env.Err, "judge report:", err)
		return 2
	}
	writeStepSummary(env, profile, g.notes, res)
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
	if !res.passed {
		fmt.Fprintln(env.Out, "\nRESULT: FAIL")
		for _, r := range res.reasons {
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

// writeNotes tells what the reviewer should know about the gate's inputs.
func (g *readyGate) writeNotes(w io.Writer) {
	if len(g.notes) == 0 {
		return
	}
	fmt.Fprintln(w)
	for _, n := range g.notes {
		fmt.Fprintln(w, "NOTE:", n)
	}
}

func writeStepSummary(env *cli.Env, p domain.Profile, notes []string, res scanned) {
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
	if !res.passed {
		status = "❌ failed"
	}
	counts := map[domain.Severity]int{}
	for _, x := range visible(res.findings) {
		counts[x.Severity]++
	}
	fmt.Fprintf(f, "## Cigua scan %s\n\nProfile `%s`, fail on `%s`.\n\n| Critical | High | Medium | Low |\n|---|---|---|---|\n| %d | %d | %d | %d |\n\n",
		status, p.Name, p.FailOn, counts[domain.SeverityCritical], counts[domain.SeverityHigh], counts[domain.SeverityMedium], counts[domain.SeverityLow])
	for _, part := range append([]listing{{"Gate inputs", notes}, {"Gate reasons", res.reasons}}, res.parts()...) {
		if len(part.lines) > 0 {
			fmt.Fprintf(f, "<details><summary>%s</summary>\n\n- %s\n\n</details>\n", part.title, strings.Join(part.lines, "\n- "))
		}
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
