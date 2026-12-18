package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/credentials"
	"github.com/ayege/cigua/adapters/outbound/findingstore"
	"github.com/ayege/cigua/adapters/outbound/opa"
	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/adapters/outbound/store"
	"github.com/ayege/cigua/adapters/outbound/sys"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/internal/commalist"
	"github.com/ayege/cigua/internal/wiring"
)

func init() {
	registry = append(registry, func() []cli.Command {
		return []cli.Command{{Name: "bench check", Summary: "scheduled quality checks: run, gate against baselines, publish bench_regression events (--config FILE)", Run: runBenchCheck}}
	})
}

// benchChecksFile is the --config file of `cigua bench check` (ADR-0035).
type benchChecksFile struct {
	// TLS is this job's certificate for mTLS to plugins with tls: true
	// (ADR-0046 decision 1), as in the plugins file.
	TLS    *pluginrt.TLSFilesSpec `json:"tls,omitempty"`
	Checks []benchCheckSpec       `json:"checks"`
}

type benchCheckSpec struct {
	Name     string `json:"name"`
	Detector string `json:"detector"`
	Endpoint string `json:"endpoint,omitempty"`
	TLS      bool   `json:"tls,omitempty"`
	// Identity and Plaintext are the plugins file's (ADR-0046 decision 1).
	Identity  []string `json:"identity,omitempty"`
	Plaintext bool     `json:"plaintext,omitempty"`
	clientTLS credentials.TLSFiles
	Builtin   bool   `json:"builtin,omitempty"`
	Suite     string `json:"suite"`
	Baseline  string `json:"baseline,omitempty"`
	// BaselineDir is a directory of scorecards: the check gates against the
	// one of its detector and suite for the version that runs, else the newest
	// release, so a plugin upgrade does not keep an old file's name (B550).
	// Not with baseline.
	BaselineDir string  `json:"baselineDir,omitempty"`
	Threshold   float64 `json:"threshold,omitempty"`
	Mutations   string  `json:"mutations,omitempty"`
	// Timeout is the per-call timeout (default 10s); Concurrency defaults to 2.
	Timeout     string `json:"timeout,omitempty"`
	Concurrency int    `json:"concurrency,omitempty"`
	Limits      struct {
		MaxF1Drop    float64 `json:"maxF1Drop,omitempty"`
		MaxFPRRise   float64 `json:"maxFPRRise,omitempty"`
		P95Budget    string  `json:"p95Budget,omitempty"`
		MaxErrorRate float64 `json:"maxErrorRate,omitempty"`
	} `json:"limits,omitempty"`
	Targets map[string]struct {
		MinF1     float64 `json:"minF1,omitempty"`
		MinRecall float64 `json:"minRecall,omitempty"`
		MaxFPR    float64 `json:"maxFPR,omitempty"`
	} `json:"targets,omitempty"`
}

func loadBenchChecks(path string) ([]benchCheckSpec, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- the operator names the file
	if err != nil {
		return nil, err
	}
	var f benchChecksFile
	if err := yaml.UnmarshalStrict(b, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if t := f.TLS; t != nil && (t.Cert == "" || t.Key == "" || t.Bundle == "") {
		return nil, fmt.Errorf("%s: tls needs cert, key and bundle", path)
	}
	seen := map[string]bool{}
	for i := range f.Checks {
		if f.Checks[i].TLS && f.TLS != nil {
			f.Checks[i].clientTLS = credentials.TLSFiles{Cert: f.TLS.Cert, Key: f.TLS.Key, Bundle: f.TLS.Bundle}
		}
	}
	for i, c := range f.Checks {
		switch {
		case c.Name == "" || c.Detector == "" || c.Suite == "":
			return nil, fmt.Errorf("%s: check %d needs name, detector and suite", path, i)
		case (c.Endpoint == "") == !c.Builtin:
			return nil, fmt.Errorf("%s: check %s needs exactly one of endpoint and builtin", path, c.Name)
		case c.Baseline != "" && c.BaselineDir != "":
			return nil, fmt.Errorf("%s: check %s names baseline and baselineDir; choose one", path, c.Name)
		case seen[c.Name]:
			return nil, fmt.Errorf("%s: duplicate check %s", path, c.Name)
		}
		seen[c.Name] = true
	}
	return f.Checks, nil
}

func runBenchCheck(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "bench check")
	config := fs.String("config", "", "checks `FILE` (required)")
	out := fs.String("out", "", "`DIR` to store the new scorecards in (\"\" = do not store)")
	sink := fs.String("sink", env.Getenv("K_SINK"), "CloudEvents sink `URL` for bench_regression decision events (default $K_SINK; headers from $CIGUA_SINK_HEADERS_ENV, private CA from $CIGUA_SINK_CA_FILE)")
	storeDir := fs.String("store", env.Getenv("CIGUA_STORE_DIR"), "local store `DIR` to record bench_regression events in (search it with cigua decisions --store)")
	intelDir := fs.String("intel-dir", "", "threat-intel cache `DIR` for built-in package checks")
	only := fs.String("only", "", "comma list of check `NAMES` to run (default all)")
	if fs.Parse(args) != nil || *config == "" {
		fmt.Fprintln(env.Err, "usage: cigua bench check --config FILE [--out DIR] [--sink URL] [--store DIR]")
		return 2
	}
	checks, err := loadBenchChecks(*config)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	pol, err := opa.New()
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	var pubs findingstore.TeeDecisions
	if *sink != "" {
		p, err := wiring.SinkPublisher(*sink, "cigua/bench", env.Getenv, env.Catalog, cliProduct(env))
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		pubs = append(pubs, p)
	}
	if *storeDir != "" {
		st, err := findingstore.OpenStore(*storeDir, env.Catalog, 30*24*time.Hour)
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		defer func() { _ = st.Close() }()
		pubs = append(pubs, st)
	}
	var decisions *app.DecisionLog
	if len(pubs) > 0 {
		decisions = &app.DecisionLog{Publisher: pubs, Clock: sys.Clock{}, IDs: sys.IDGen{}}
	}
	want := map[string]bool{}
	for _, n := range commalist.Split(*only) {
		want[n] = true
	}
	failed, errored := 0, 0
	for _, c := range checks {
		if len(want) > 0 && !want[c.Name] {
			continue
		}
		res, err := runOneCheck(ctx, env, c, pol, decisions, *out, *intelDir)
		switch {
		case err != nil:
			errored++
			fmt.Fprintf(env.Out, "ERROR %s: %v\n", c.Name, err)
		case !res.Gate.Passed:
			failed++
			fmt.Fprintf(env.Out, "FAIL  %s: %s %s on %s\n", c.Name, res.Scorecard.Detector, res.Scorecard.Version, res.Scorecard.Suite)
			for _, r := range res.Gate.Reasons {
				fmt.Fprintln(env.Out, "        ", r)
			}
		default:
			fmt.Fprintf(env.Out, "PASS  %s: %s %s on %s\n", c.Name, res.Scorecard.Detector, res.Scorecard.Version, res.Scorecard.Suite)
		}
	}
	fmt.Fprintf(env.Out, "%d failed, %d errors\n", failed, errored)
	if failed > 0 || errored > 0 {
		return 1
	}
	return 0
}

func runOneCheck(ctx context.Context, env *cli.Env, c benchCheckSpec, pol ports.PolicyDecider, decisions *app.DecisionLog, out, intelDir string) (app.BenchCheckResult, error) {
	suite, err := loadSuite(env, c.Suite)
	if err != nil {
		return app.BenchCheckResult{}, fmt.Errorf("suite: %w", err)
	}
	var dets ports.DetectorRunner
	running := ""
	if c.Builtin {
		dets = wiring.BuiltinDetectors(intelDir)
	} else {
		g, err := pluginrt.NewGRPCDetectors(ctx, []pluginrt.PluginSpec{{Name: c.Detector, Kind: "Detector", Endpoint: c.Endpoint,
			TLS: c.TLS, Identity: c.Identity, Plaintext: c.Plaintext, ClientTLS: c.clientTLS}})
		if err != nil {
			return app.BenchCheckResult{}, err
		}
		defer g.Close()
		dets = g
		if refs := g.Detectors(); len(refs) == 1 {
			running = refs[0].Version
		}
	}
	base, err := checkBaseline(ctx, c, suite.Name, running)
	if err != nil {
		return app.BenchCheckResult{}, err
	}
	opts := app.BenchOptions{Threshold: c.Threshold, Concurrency: c.Concurrency, Timeout: 10 * time.Second}
	if opts.Threshold == 0 {
		opts.Threshold = 0.5
	}
	if opts.Concurrency == 0 {
		opts.Concurrency = 2
	}
	if c.Timeout != "" {
		if opts.Timeout, err = time.ParseDuration(c.Timeout); err != nil {
			return app.BenchCheckResult{}, fmt.Errorf("timeout: %w", err)
		}
	}
	switch c.Mutations {
	case "", "none":
	case "all":
		opts.Mutations = app.MutationNames()
	default:
		opts.Mutations = strings.Split(c.Mutations, ",")
	}
	limits := app.BenchLimits{MaxF1Drop: c.Limits.MaxF1Drop, MaxFPRRise: c.Limits.MaxFPRRise, MaxErrorRate: c.Limits.MaxErrorRate,
		Targets: map[domain.DetectionID]app.BenchTarget{}}
	if c.Limits.P95Budget != "" {
		if limits.P95Budget, err = time.ParseDuration(c.Limits.P95Budget); err != nil {
			return app.BenchCheckResult{}, fmt.Errorf("p95Budget: %w", err)
		}
	}
	for id, t := range c.Targets {
		limits.Targets[domain.DetectionID(id)] = app.BenchTarget{MinF1: t.MinF1, MinRecall: t.MinRecall, MaxFPR: t.MaxFPR}
	}
	run := &app.RunBench{Detectors: dets, Clock: sys.Clock{}}
	if out != "" {
		if err := os.MkdirAll(filepath.Clean(out), 0o750); err != nil {
			return app.BenchCheckResult{}, err
		}
		run.Store = store.Scorecards{Dir: out}
	}
	uc := &app.CheckBench{Bench: run, Gate: &app.GateBench{Policy: pol}, Decisions: decisions}
	return uc.Check(ctx, c.Name, c.Detector, suite, opts, base, limits)
}

// checkBaseline is the scorecard c gates against: its baseline file, or the
// scorecard of its detector on the suite, for the version that runs, from
// its baselineDir (B550). None: the check has no baseline. A baselineDir with
// no scorecard for the detector and suite is an error, not a pass: a check
// that gates nothing would report green forever.
func checkBaseline(ctx context.Context, c benchCheckSpec, suiteName, running string) (*domain.Scorecard, error) {
	switch {
	case c.Baseline != "":
		b, err := readScorecard(c.Baseline)
		if err != nil {
			return nil, fmt.Errorf("baseline: %w", err)
		}
		return &b, nil
	case c.BaselineDir != "":
		b, ok, err := (store.Scorecards{Dir: c.BaselineDir}).Baseline(ctx, c.Detector, suiteName, running)
		if err != nil {
			return nil, fmt.Errorf("baselineDir: %w", err)
		}
		if !ok {
			return nil, fmt.Errorf("baselineDir %s has no scorecard of %s on suite %s", c.BaselineDir, c.Detector, suiteName)
		}
		return &b, nil
	}
	return nil, nil
}
