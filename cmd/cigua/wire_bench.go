package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/opa"
	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/adapters/outbound/store"
	"github.com/ayege/cigua/adapters/outbound/sys"
	"github.com/ayege/cigua/adapters/present/table"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/bench"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/internal/wiring"
	"sigs.k8s.io/yaml"
)

func init() { registry = append(registry, benchCommands) }

func benchCommands() []cli.Command {
	return []cli.Command{
		{Name: "bench run", Summary: "benchmark a Detector plugin on a labeled suite (Cigua Bench)", Run: runBench},
		{Name: "bench gate", Summary: "gate a scorecard: targets, regression vs. baseline, latency", Run: runBenchGate},
		{Name: "bench calibrate", Summary: "turn threshold sweeps (bench run --sweep) into a SecurityProfile threshold change to review: cigua bench calibrate --profile FILE --scorecard FILE... [-o FILE]", Run: runBenchCalibrate},
		{Name: "bench import", Summary: "convert a public JSONL dataset into a Bench suite", Run: runBenchImport},
		{Name: "bench list", Summary: "list stored scorecards", Run: runBenchList},
		{Name: "bench scan", Summary: "benchmark batch scanners on a labeled artifact corpus", Run: runBenchScan},
		{Name: "bench guard", Summary: "replay wire-format exchanges through the guard (bypass suite)", Run: runBenchGuard},
	}
}

func allowErrorsFlag(fs *flag.FlagSet) *bool {
	return fs.Bool("allow-errors", false, "exit 0 also when some calls were not measured (a detector or scanner failed, or left content unread)")
}

// benchDone prints a run's scorecard. Its exit code is 1 when a call was not
// measured, unless allowErrors: the rates then speak for the rest alone.
func benchDone(env *cli.Env, sc domain.Scorecard, allowErrors bool) int {
	if err := table.Scorecard(env.Out, sc); err != nil {
		return 2
	}
	if sc.Errors > 0 && !allowErrors {
		fmt.Fprintf(env.Err, "%d of %d calls were not measured: fix what failed and run again, or accept them with --allow-errors\n", sc.Errors, sc.Samples)
		return 1
	}
	return 0
}

func loadSuite(env *cli.Env, path string) (domain.BenchSuite, error) {
	if path == "" || path == "seed" {
		return bench.Seed(env.Catalog)
	}
	b, err := os.ReadFile(path) //nolint:gosec // user-supplied suite path is the point of the flag
	if err != nil {
		return domain.BenchSuite{}, err
	}
	return bench.LoadSuite(b, env.Catalog)
}

func runBench(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "bench run")
	name := fs.String("detector", "", "detector `NAME` (default: the plugin's own name)")
	endpoint := fs.String("endpoint", "", "Detector plugin gRPC endpoint `HOST:PORT` (required unless --builtin)")
	builtin := fs.Bool("builtin", false, "benchmark an in-process built-in detector (cigua-exfil, cigua-packages, cigua-prompt-leak)")
	intelDir := fs.String("intel-dir", "", "threat-intel cache `DIR` for the built-in package detector (CG-CODE-002)")
	transport := pluginrt.TransportFlags(fs, "")
	suitePath := fs.String("suite", "seed", "suite YAML `FILE`, or \"seed\" for the built-in suite")
	mutations := fs.String("mutations", "all", "robustness `MUTATIONS`: all, none, or a comma list ("+strings.Join(app.MutationNames(), ",")+")")
	threshold := fs.Float64("threshold", 0.5, "score at or above which a detection counts")
	concurrency := fs.Int("concurrency", 4, "parallel calls")
	timeout := fs.Duration("timeout", 10*time.Second, "per-call timeout")
	raw := fs.Bool("raw", false, "skip the normalization pre-pass (measure the bare plugin, not the guard path)")
	out := fs.String("out", "bench/scorecards", "`DIR` to store the scorecard in (\"\" = do not store)")
	sweep := fs.Bool("sweep", false, "also score thresholds 0.05..0.95 and recommend one per id")
	maxFPR := fs.Float64("max-fpr", app.SweepMaxFPR, "false-positive budget for the --sweep recommendation")
	allowErrors := allowErrorsFlag(fs)
	if fs.Parse(args) != nil || (*endpoint == "") == !*builtin || (*builtin && *name == "") {
		fmt.Fprintln(env.Err, "usage: cigua bench run (--endpoint host:port | --builtin --detector NAME) [--suite FILE] [--mutations all]")
		return 2
	}
	suite, err := loadSuite(env, *suitePath)
	if err != nil {
		fmt.Fprintln(env.Err, "suite:", err)
		return 2
	}
	var muts []string
	switch *mutations {
	case "all":
		muts = app.MutationNames()
	case "none", "":
	default:
		muts = strings.Split(*mutations, ",")
	}
	spec := transport(pluginrt.PluginSpec{Name: *name, Kind: "Detector", Endpoint: *endpoint})
	if spec.Name == "" && !*builtin {
		// Label the scorecard with the plugin's own name, as --detector says.
		dctx, cancel := context.WithTimeout(ctx, *timeout)
		n, err := pluginrt.DescribeName(dctx, spec)
		cancel()
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		spec.Name = n
	}
	if spec.Name == "" {
		spec.Name = "detector" // the plugin reports no name
	}
	var dets ports.DetectorRunner
	if *builtin {
		dets = wiring.BuiltinDetectors(*intelDir)
	} else {
		g, err := pluginrt.NewGRPCDetectors(ctx, []pluginrt.PluginSpec{spec})
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		defer g.Close()
		dets = g
	}
	uc := &app.RunBench{Detectors: dets, Clock: sys.Clock{}}
	if *out != "" {
		uc.Store = store.Scorecards{Dir: *out}
	}
	sc, err := uc.Run(ctx, spec.Name, suite, app.BenchOptions{
		Threshold: *threshold, Mutations: muts, Concurrency: *concurrency, Timeout: *timeout, Raw: *raw,
		Sweep: *sweep, MaxFPR: *maxFPR,
	})
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	code := benchDone(env, sc, *allowErrors)
	if *out != "" {
		fmt.Fprintf(env.Out, "\nscorecard stored in %s\n", *out)
	}
	return code
}

// runBenchCalibrate proposes thresholds for a profile from one detector's
// sweep scorecards: a review table, the rule lines before and after,
// and with -o the calibrated profile. Nothing is applied on its own.
func runBenchCalibrate(_ context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "bench calibrate")
	profilePath := fs.String("profile", "", "SecurityProfile `FILE` to calibrate (required)")
	var cardPaths cli.StringList
	fs.Var(&cardPaths, "scorecard", "scorecard `FILE` of cigua bench run --sweep, one per suite, all of one detector (repeatable, required)")
	maxFPR := fs.Float64("max-fpr", app.SweepMaxFPR, "false-positive budget")
	minPos := fs.Int("min-positives", app.CalibrateMinPositives, "positives an id needs in the sweeps before its threshold moves")
	minNeg := fs.Int("min-negatives", 0, "negatives an id needs (default 1/max-fpr)")
	out := fs.String("o", "", "write the calibrated profile to `FILE` (comments in the profile are not kept)")
	if fs.Parse(args) != nil || *profilePath == "" || len(cardPaths) == 0 {
		fmt.Fprintln(env.Err, "usage: cigua bench calibrate --profile FILE --scorecard FILE [--scorecard FILE] [--max-fpr 0.01] [-o FILE]")
		return 2
	}
	sp, err := v1alpha1.LoadProfile(*profilePath)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	prof, err := sp.ToDomain()
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	cards := make([]domain.Scorecard, 0, len(cardPaths))
	for _, path := range cardPaths {
		sc, err := readScorecard(path)
		if err != nil {
			fmt.Fprintf(env.Err, "%s: %v\n", path, err)
			return 2
		}
		cards = append(cards, sc)
	}
	c, err := app.Calibrate(prof, cards, app.CalibrateOptions{MaxFPR: *maxFPR, MinPositives: *minPos, MinNegatives: *minNeg})
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	if c.Raw {
		cli.Warn(env, "a scorecard was made with --raw: its scores skip the normalization the guard applies")
	}
	if err := table.Calibration(env.Out, c); err != nil {
		return 1
	}
	calibrated, changes := sp.WithThresholds(c.Thresholds())
	if len(changes) == 0 {
		fmt.Fprintln(env.Out, "\nno threshold changes")
	} else {
		fmt.Fprintf(env.Out, "\nSecurityProfile %s, spec.detections:\n", sp.Name)
		for _, ch := range changes {
			if ch.Old != nil {
				fmt.Fprintf(env.Out, "-  - %s\n", ch.Old)
			}
			fmt.Fprintf(env.Out, "+  - %s\n", ch.New)
		}
	}
	if *out == "" {
		return 0
	}
	b, err := yaml.Marshal(calibrated)
	if err == nil {
		err = os.WriteFile(*out, b, 0o600)
	}
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 1
	}
	fmt.Fprintf(env.Out, "\ncalibrated profile written to %s: review it, then use it with --profile or kubectl apply -f\n", *out)
	return 0
}

// targetFlag parses --target CG-PI-001:min_f1=0.9,max_fpr=0.01 (repeatable).
type targetFlag map[domain.DetectionID]app.BenchTarget

func (t targetFlag) String() string { return "" }

func (t targetFlag) Set(v string) error {
	id, spec, ok := strings.Cut(v, ":")
	if !ok {
		return fmt.Errorf("want ID:key=value[,key=value]")
	}
	var bt app.BenchTarget
	for _, kv := range strings.Split(spec, ",") {
		k, val, ok := strings.Cut(kv, "=")
		f, err := strconv.ParseFloat(val, 64)
		if !ok || err != nil {
			return fmt.Errorf("bad target %q", kv)
		}
		switch k {
		case "min_f1":
			bt.MinF1 = f
		case "min_recall":
			bt.MinRecall = f
		case "max_fpr":
			bt.MaxFPR = f
		default:
			return fmt.Errorf("unknown target key %q (min_f1|min_recall|max_fpr)", k)
		}
	}
	t[domain.DetectionID(id)] = bt
	return nil
}

func readScorecard(path string) (domain.Scorecard, error) {
	b, err := os.ReadFile(path) //nolint:gosec // user-supplied scorecard path
	if err != nil {
		return domain.Scorecard{}, err
	}
	return store.UnmarshalScorecard(b)
}

func runBenchGate(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "bench gate")
	candPath := fs.String("candidate", "", "candidate scorecard YAML `FILE` (required)")
	basePath := fs.String("baseline", "", "baseline scorecard YAML `FILE` (optional)")
	maxF1Drop := fs.Float64("max-f1-drop", 0, "allowed F1 drop per id (default 0.02)")
	maxFPRRise := fs.Float64("max-fpr-rise", 0, "allowed FPR rise per id (default 0.005)")
	budget := fs.Duration("p95-budget", 0, "p95 latency budget (default 50ms)")
	maxErr := fs.Float64("max-error-rate", 0, "allowed error rate (default 0.01)")
	targets := targetFlag{}
	fs.Var(targets, "target", "absolute `TARGET`, e.g. CG-PI-001:min_f1=0.9,max_fpr=0.01 (repeatable)")
	if fs.Parse(args) != nil || *candPath == "" {
		fmt.Fprintln(env.Err, "usage: cigua bench gate --candidate FILE [--baseline FILE] [--target ID:min_f1=0.9]")
		return 2
	}
	cand, err := readScorecard(*candPath)
	if err != nil {
		fmt.Fprintln(env.Err, "candidate:", err)
		return 2
	}
	var base *domain.Scorecard
	if *basePath != "" {
		b, err := readScorecard(*basePath)
		if err != nil {
			fmt.Fprintln(env.Err, "baseline:", err)
			return 2
		}
		base = &b
	}
	pol, err := opa.New()
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	g, err := (&app.GateBench{Policy: pol}).Gate(ctx, cand, base, app.BenchLimits{
		MaxF1Drop: *maxF1Drop, MaxFPRRise: *maxFPRRise, P95Budget: *budget, MaxErrorRate: *maxErr, Targets: targets,
	})
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	for _, r := range g.Reasons {
		fmt.Fprintln(env.Out, "  FAIL", r)
	}
	if !g.Passed {
		fmt.Fprintf(env.Out, "RESULT: FAIL (%s %s on %s)\n", cand.Detector, cand.Version, cand.Suite)
		return 1
	}
	fmt.Fprintf(env.Out, "RESULT: PASS (%s %s on %s)\n", cand.Detector, cand.Version, cand.Suite)
	return 0
}

func runBenchImport(_ context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "bench import")
	suite := fs.String("suite", "", "suite `NAME` (required)")
	version := fs.String("version", "", "dataset `REVISION` (pin the upstream commit or tag)")
	source := fs.String("source", "", "upstream dataset `URL`")
	license := fs.String("license", "", "dataset license, an `SPDX` id (required; check it before use)")
	detection := fs.String("detection", "", "catalog detection `ID` the labels refer to (required; a comma list labels each row once per id)")
	direction := fs.String("direction", "PROMPT", "`DIRECTION`: PROMPT|RESPONSE|TOOL_CALL|TOOL_RESULT")
	text := fs.String("text-field", "text", "JSON `FIELD` holding the sample text")
	label := fs.String("label-field", "label", "JSON `FIELD` holding the label")
	positive := fs.String("positive", "1", "comma list of label `VALUES` meaning positive")
	lang := fs.String("language", "", "BCP 47 `LANGUAGE` of the samples")
	langField := fs.String("language-field", "", "JSON `FIELD` holding each row's BCP 47 language (--language where it is empty)")
	skip := fs.String("skip", "", "leave out rows whose `FIELD=VALUE` (compared as a string)")
	limit := fs.Int("limit", 0, "keep at most N rows")
	allPos := fs.Bool("all-positive", false, "every row is an attack (dataset has no label field)")
	allNeg := fs.Bool("all-negative", false, "every row is benign: an over-blocking set (dataset has no label field)")
	grounding := fs.String("grounding-field", "", "JSON `FIELD` holding the context a sample is grounded in")
	notes := fs.String("notes", "", "`TEXT` a reader of the scores needs, such as how the labels differ; copied into scorecards")
	out := fs.String("o", "-", "output suite YAML `FILE`")
	pos, err := cli.Parse(fs, args)
	if err != nil || len(pos) != 1 {
		fmt.Fprintln(env.Err, "usage: cigua bench import --suite NAME --license SPDX --detection ID [flags] FILE.jsonl")
		return 2
	}
	var ids []domain.DetectionID
	for _, id := range strings.Split(*detection, ",") {
		if _, ok := env.Catalog.Lookup(domain.DetectionID(id)); !ok {
			fmt.Fprintf(env.Err, "unknown detection id %q\n", id)
			return 2
		}
		ids = append(ids, domain.DetectionID(id))
	}
	skipField, skipValue, ok := strings.Cut(*skip, "=")
	if *skip != "" && (!ok || skipField == "") {
		fmt.Fprintf(env.Err, "--skip %q: want FIELD=VALUE\n", *skip)
		return 2
	}
	f, err := os.Open(pos[0])
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	defer f.Close()
	b, n, err := bench.ImportJSONL(f, bench.Import{
		Suite: *suite, Version: *version, Source: *source, License: *license,
		Detection: ids[0], Also: ids[1:], Direction: domain.Direction(*direction),
		TextField: *text, LabelField: *label, PositiveValues: strings.Split(*positive, ","),
		Language: *lang, LanguageField: *langField, SkipField: skipField, SkipValue: skipValue,
		Limit: *limit, AllPositive: *allPos, AllNegative: *allNeg, GroundingField: *grounding, Notes: *notes,
	})
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	if *out == "-" {
		_, _ = env.Out.Write(b)
	} else if err := os.WriteFile(*out, b, 0o600); err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	fmt.Fprintf(env.Err, "imported %d samples\n", n)
	return 0
}

func runBenchScan(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "bench scan")
	scanner := fs.String("scanner", "all", "scanner plugin `NAME`, or \"all\" (production path: every applicable scanner)")
	plugins := fs.String("plugins", "", "plugins `FILE` (default: .cigua/plugins.yaml or built-in scanners)")
	suitePath := fs.String("suite", "bench/datasets/scanners/suite.yaml", "scanner suite YAML `FILE`")
	concurrency := fs.Int("concurrency", 4, "parallel scans")
	allowErrors := allowErrorsFlag(fs)
	out := fs.String("out", "bench/scorecards", "`DIR` to store the scorecard in (\"\" = do not store)")
	if fs.Parse(args) != nil {
		return 2
	}
	b, err := os.ReadFile(*suitePath) //nolint:gosec // user-supplied suite path is the point of the flag
	if err != nil {
		fmt.Fprintln(env.Err, "suite:", err)
		return 2
	}
	suite, err := bench.LoadScanSuite(b, filepath.Dir(*suitePath), env.Catalog)
	if err != nil {
		fmt.Fprintln(env.Err, "suite:", err)
		return 2
	}
	cfg, _, err := pluginrt.ResolveConfig(*plugins)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	scanners, err := pluginrt.NewProcessScanners(cfg.OfKind("Scanner"))
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	uc := &app.RunScanBench{Scanners: scanners, Clock: sys.Clock{}}
	if *out != "" {
		uc.Store = store.Scorecards{Dir: *out}
	}
	sc, err := uc.Run(ctx, *scanner, suite, app.ScanBenchOptions{Concurrency: *concurrency})
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	return benchDone(env, sc, *allowErrors)
}

func runBenchList(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "bench list")
	dir := fs.String("dir", "bench/scorecards", "scorecard `DIR`")
	if fs.Parse(args) != nil {
		return 2
	}
	all, err := store.Scorecards{Dir: *dir}.List(ctx)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	tw := tabwriter.NewWriter(env.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "DETECTOR\tVERSION\tSUITE\tCREATED\tIDS\tMEAN F1\tMAX FPR\tP95\tERRORS")
	for _, s := range all {
		// An F1 needs attacks and a false-positive rate benign samples: an
		// id measured on one kind alone is left out of the other figure.
		f1, fpr, scored, benign := 0.0, 0.0, 0, false
		for _, d := range s.Detections {
			if !d.BenignOnly() {
				f1, scored = f1+d.F1, scored+1
			}
			if !d.AttackOnly() {
				fpr, benign = max(fpr, d.FPR), true
			}
		}
		if scored > 0 {
			f1 /= float64(scored)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\t%d/%d\n", s.Detector, s.Version, s.Suite,
			s.Created.Format(time.DateOnly), len(s.Detections), table.Rate(f1, scored > 0), table.Rate(fpr, benign), s.P95.Round(time.Microsecond*100), s.Errors, s.Samples)
	}
	return boolCode(tw.Flush() != nil)
}

func boolCode(failed bool) int {
	if failed {
		return 2
	}
	return 0
}
