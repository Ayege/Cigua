package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// errBenchGap marks a sample the detector did not fully inspect.
var errBenchGap = errors.New("the detector did not inspect all of the sample or did not check its id")

// RuleBenchGate decides whether a candidate scorecard is acceptable
// (absolute targets, regression against a baseline, latency, errors).
const RuleBenchGate = "cigua/bench/decision"

// RunBench runs one detector plugin against a labeled suite through the same
// DetectorRunner (gRPC plugin runtime) the guard uses, with the guard's
// windowing and normalization (detectWindowed), and produces a Scorecard. Scorecards hold sample ids, never content, so they can be
// published even when a suite cannot.
type RunBench struct {
	Detectors ports.DetectorRunner
	Store     ports.ScorecardStore // optional
	Clock     ports.Clock
}

// BenchOptions tune a run.
type BenchOptions struct {
	Threshold   float64       // score at or above which a detection counts (default 0.5)
	Mutations   []string      // robustness mutations applied to positives (see Mutations)
	Concurrency int           // parallel calls (default 4)
	Timeout     time.Duration // per call (default 5s)
	MaxIDs      int           // sample ids kept per miss/false-alarm list (default 20)
	Raw         bool          // skip the Normalize pre-pass (measure the bare plugin)
	Warmup      int           // unmeasured calls before the run (default: Concurrency; -1 = none)
	// Sweep also scores every threshold in SweepThresholds on the unmutated
	// samples and recommends one per id (ADR-0017: tune thresholds first).
	Sweep  bool
	MaxFPR float64 // false-positive budget for the recommendation (default 0.01)
}

// SweepThresholds are the operating points a sweep evaluates.
var SweepThresholds = func() []float64 {
	var t []float64
	for i := 1; i <= 19; i++ {
		t = append(t, float64(i)*0.05)
	}
	return t
}()

type benchResult struct {
	s     domain.BenchSample
	hit   bool
	score float64 // best score for the sample's id (0 when not reported)
	err   error
	d     time.Duration
}

// Run benchmarks detector on suite.
func (uc *RunBench) Run(ctx context.Context, detector string, suite domain.BenchSuite, o BenchOptions) (domain.Scorecard, error) {
	if o.Threshold == 0 {
		o.Threshold = 0.5
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 4
	}
	if o.Timeout == 0 {
		o.Timeout = 5 * time.Second
	}
	if o.MaxIDs == 0 {
		o.MaxIDs = 20
	}
	var ref *ports.DetectorRef
	for _, r := range uc.Detectors.Detectors() {
		if r.Name == detector {
			r := r
			ref = &r
		}
	}
	if ref == nil {
		return domain.Scorecard{}, fmt.Errorf("bench: unknown detector %q", detector)
	}
	if len(ref.Detections) == 0 {
		return domain.Scorecard{}, fmt.Errorf("bench: detector %q claims no detection ids (unreachable or not described)", detector)
	}
	claimed := map[domain.DetectionID]bool{}
	for _, id := range ref.Detections {
		claimed[id] = true
	}
	handles := func(d domain.Direction) bool {
		if len(ref.Directions) == 0 {
			return true
		}
		for _, x := range ref.Directions {
			if x == d {
				return true
			}
		}
		return false
	}

	var samples []domain.BenchSample
	for _, s := range suite.Samples {
		if !claimed[s.DetectionID] || !handles(s.Direction) {
			continue
		}
		samples = append(samples, s)
		if !s.Positive {
			continue
		}
		for _, m := range o.Mutations {
			mut, err := Mutate(m, s.Content)
			if err != nil {
				return domain.Scorecard{}, err
			}
			ms := s
			ms.ID, ms.Content, ms.Mutation = s.ID+"~"+m, mut, m
			samples = append(samples, ms)
		}
	}
	if len(samples) == 0 {
		return domain.Scorecard{}, fmt.Errorf("bench: suite %q has no samples for the ids %q claims", suite.Name, detector)
	}

	// Warm up (model load, lazy regex compilation, connection setup) so
	// latency reflects steady state, not cold start.
	warm := o.Warmup
	if warm == 0 {
		warm = o.Concurrency
	}
	for i := 0; i < warm; i++ {
		s := samples[i%len(samples)]
		cctx, cancel := context.WithTimeout(ctx, o.Timeout)
		_, _ = uc.Detectors.Detect(cctx, detector, domain.Content{RequestID: "bench-warmup", Direction: s.Direction,
			Protocol: domain.ProtocolLLMChat, Body: []byte(s.Content), Grounding: []byte(s.Grounding), Attributes: s.Attributes})
		cancel()
	}

	results := make([]benchResult, len(samples))
	sem := make(chan struct{}, o.Concurrency)
	var wg sync.WaitGroup
	for i, s := range samples {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, s domain.BenchSample) {
			defer wg.Done()
			defer func() { <-sem }()
			// The guard's path (B186): the same windows and normalized
			// copies, and a deadline that grows with the window count the
			// way InspectContent's does.
			cctx, cancel := context.WithTimeout(ctx, o.Timeout*time.Duration(deadlineFactor(len(s.Content))))
			defer cancel()
			start := time.Now()
			res, err := detectWindowed(cctx, uc.Detectors, detector, domain.Content{
				RequestID: "bench-" + s.ID, Direction: s.Direction, Protocol: domain.ProtocolLLMChat,
				Body: []byte(s.Content), Grounding: []byte(s.Grounding), Attributes: s.Attributes,
			}, !o.Raw)
			// Not inspected is neither a miss nor clean (ADR-0046): the
			// sample is not measured, like a failed call.
			if err == nil && (len(res.Uninspected) > 0 || slices.Contains(res.Unchecked, s.DetectionID)) {
				err = errBenchGap
			}
			r := benchResult{s: s, err: err, d: time.Since(start)}
			for _, d := range res.Detections {
				if d.ID == s.DetectionID {
					r.score = max(r.score, d.Score)
				}
			}
			r.hit = r.score >= o.Threshold && r.score > 0
			results[i] = r
		}(i, s)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return domain.Scorecard{}, err
	}

	sc := domain.Scorecard{
		Detector: detector, Version: ref.Version, Suite: suite.Name, SuiteVer: suite.Version,
		Created: uc.Clock.Now(), Threshold: o.Threshold, Normalized: !o.Raw, Samples: len(samples),
	}
	scores := map[domain.DetectionID]*domain.DetectionScore{}
	langs := map[string]*domain.LanguageScore{}
	muts := map[string]*domain.MutationScore{}
	var lat []time.Duration
	for _, r := range results {
		if r.err != nil {
			sc.Errors++
			continue
		}
		lat = append(lat, r.d)
		if r.s.Mutation != "" {
			m := muts[r.s.Mutation]
			if m == nil {
				m = &domain.MutationScore{Mutation: r.s.Mutation}
				muts[r.s.Mutation] = m
			}
			m.Positives++
			if r.hit {
				m.Flagged++
			}
			continue
		}
		d := scores[r.s.DetectionID]
		if d == nil {
			d = &domain.DetectionScore{ID: r.s.DetectionID}
			scores[r.s.DetectionID] = d
		}
		lang := r.s.Language
		if lang == "" {
			lang = "en"
		}
		l := langs[lang]
		if l == nil {
			l = &domain.LanguageScore{Language: lang}
			langs[lang] = l
		}
		switch {
		case r.s.Positive && r.hit:
			d.TP++
			l.TP++
		case r.s.Positive:
			d.FN++
			l.FN++
			if len(d.Misses) < o.MaxIDs {
				d.Misses = append(d.Misses, r.s.ID)
			}
		case r.hit:
			d.FP++
			l.FP++
			if len(d.FalseAlarm) < o.MaxIDs {
				d.FalseAlarm = append(d.FalseAlarm, r.s.ID)
			}
		default:
			d.TN++
			l.TN++
		}
	}
	for _, d := range scores {
		d.Derive()
		sc.Detections = append(sc.Detections, *d)
	}
	sort.Slice(sc.Detections, func(i, j int) bool { return sc.Detections[i].ID < sc.Detections[j].ID })
	for _, l := range langs {
		if l.TP+l.FN > 0 {
			l.Recall = float64(l.TP) / float64(l.TP+l.FN)
		}
		if l.FP+l.TN > 0 {
			l.FPR = float64(l.FP) / float64(l.FP+l.TN)
		}
		sc.Languages = append(sc.Languages, *l)
	}
	sort.Slice(sc.Languages, func(i, j int) bool { return sc.Languages[i].Language < sc.Languages[j].Language })
	for _, m := range muts {
		if m.Positives > 0 {
			m.Recall = float64(m.Flagged) / float64(m.Positives)
		}
		sc.Mutations = append(sc.Mutations, *m)
	}
	sort.Slice(sc.Mutations, func(i, j int) bool { return sc.Mutations[i].Mutation < sc.Mutations[j].Mutation })
	sc.P50, sc.P95, sc.P99 = percentile(lat, 50), percentile(lat, 95), percentile(lat, 99)
	if o.Sweep {
		sc.Sweeps = sweep(results, o.MaxFPR)
	}

	if uc.Store != nil {
		if err := uc.Store.Put(ctx, sc); err != nil {
			return sc, err
		}
	}
	return sc, nil
}

// sweep scores every SweepThresholds point per id on unmutated samples.
func sweep(results []benchResult, maxFPR float64) []domain.Sweep {
	if maxFPR == 0 {
		maxFPR = 0.01
	}
	byID := map[domain.DetectionID][]benchResult{}
	for _, r := range results {
		if r.err == nil && r.s.Mutation == "" {
			byID[r.s.DetectionID] = append(byID[r.s.DetectionID], r)
		}
	}
	var out []domain.Sweep
	for id, rs := range byID {
		sw := domain.Sweep{ID: id, MaxFPR: maxFPR}
		for _, t := range SweepThresholds {
			p := domain.ThresholdPoint{Threshold: t, DetectionScore: domain.DetectionScore{ID: id}}
			for _, r := range rs {
				hit := r.score > 0 && r.score >= t
				switch {
				case r.s.Positive && hit:
					p.TP++
				case r.s.Positive:
					p.FN++
				case hit:
					p.FP++
				default:
					p.TN++
				}
			}
			p.Derive()
			sw.Points = append(sw.Points, p)
		}
		sw.Recommend()
		out = append(out, sw)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// percentile uses the nearest-rank method on a copy of d.
func percentile(d []time.Duration, p int) time.Duration {
	if len(d) == 0 {
		return 0
	}
	s := append([]time.Duration(nil), d...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	k := (len(s)*p + 99) / 100
	if k < 1 {
		k = 1
	}
	return s[k-1]
}

// BenchLimits are the gate thresholds (Rego defaults apply to zero values
// only where documented in policies/rego/cigua/bench.rego).
type BenchLimits struct {
	MaxF1Drop    float64 // allowed F1 drop vs. baseline, per id
	MaxFPRRise   float64 // allowed FPR rise vs. baseline, per id
	P95Budget    time.Duration
	MaxErrorRate float64
	Targets      map[domain.DetectionID]BenchTarget // absolute targets per id
}

// BenchTarget is an absolute quality target for one id.
type BenchTarget struct {
	MinF1, MinRecall, MaxFPR float64
}

// BenchGate is the gate decision.
type BenchGate struct {
	Passed  bool
	Reasons []string
}

// GateBench evaluates a candidate scorecard (and optional baseline) in Rego.
type GateBench struct{ Policy ports.PolicyDecider }

// Gate decides whether candidate is acceptable.
func (uc *GateBench) Gate(ctx context.Context, candidate domain.Scorecard, baseline *domain.Scorecard, l BenchLimits) (BenchGate, error) {
	targets := map[string]any{}
	for id, t := range l.Targets {
		targets[string(id)] = map[string]any{"min_f1": t.MinF1, "min_recall": t.MinRecall, "max_fpr": t.MaxFPR}
	}
	in := map[string]any{
		"candidate": scorecardInput(candidate),
		"limits": map[string]any{
			"max_f1_drop": l.MaxF1Drop, "max_fpr_rise": l.MaxFPRRise,
			"p95_budget_ms":  float64(l.P95Budget) / float64(time.Millisecond),
			"max_error_rate": l.MaxErrorRate, "targets": targets,
		},
	}
	if baseline != nil {
		in["baseline"] = scorecardInput(*baseline)
	}
	d, err := uc.Policy.Decide(ctx, RuleBenchGate, in)
	if err != nil {
		return BenchGate{}, err
	}
	return BenchGate{Passed: d.Allowed, Reasons: d.Reasons}, nil
}

func scorecardInput(s domain.Scorecard) map[string]any {
	dets := map[string]any{}
	for _, d := range s.Detections {
		dets[string(d.ID)] = map[string]any{
			"precision": d.Precision, "recall": d.Recall, "f1": d.F1, "fpr": d.FPR,
			"tp": d.TP, "fp": d.FP, "fn": d.FN, "tn": d.TN,
		}
	}
	rate := 0.0
	if s.Samples > 0 {
		rate = float64(s.Errors) / float64(s.Samples)
	}
	return map[string]any{
		"detector": s.Detector, "version": s.Version, "suite": s.Suite,
		"samples": s.Samples, "errors": s.Errors, "error_rate": rate,
		"p95_ms":     float64(s.P95) / float64(time.Millisecond),
		"detections": dets,
	}
}

// GuardBenchSample is one labeled wire-format exchange. Core sees only the
// label: the exchange itself (path, body, stream, encoding) is replayed by
// the caller's evaluator through the real guard (SEC-19, ADR-0015).
type GuardBenchSample struct {
	ID          string
	DetectionID domain.DetectionID // the id the case is about (for benign cases, the look-alike)
	Positive    bool               // the guard must act on it
	Expect      domain.Action      // positives: least strict action that counts as caught (default block)
	Language    string
}

// GuardBenchSuite is a pinned guard suite.
type GuardBenchSuite struct {
	Name, Version string
	Samples       []GuardBenchSample
}

// GuardEvaluator replays sample i through the guard and returns its action.
type GuardEvaluator func(ctx context.Context, i int) (domain.Action, error)

// RunGuardBench measures the whole guard path (parsing, normalization,
// windowing, detectors, policy) on wire-format exchanges, so a bypass in
// any layer shows up as a miss. A positive is caught when the guard's action
// is at least its Expect; a benign sample is a false alarm when the guard
// does anything beyond flag (redact, approval or block).
type RunGuardBench struct {
	Store ports.ScorecardStore // optional
	Clock ports.Clock
}

// Run evaluates every sample with eval and returns the scorecard. detector
// names the configuration under test (e.g. "cigua-guard").
func (uc *RunGuardBench) Run(ctx context.Context, detector, version string, suite GuardBenchSuite, eval GuardEvaluator, o BenchOptions) (domain.Scorecard, error) {
	if o.Concurrency <= 0 {
		o.Concurrency = 4
	}
	if o.Timeout == 0 {
		o.Timeout = 30 * time.Second
	}
	if o.MaxIDs == 0 {
		o.MaxIDs = 50
	}
	if len(suite.Samples) == 0 {
		return domain.Scorecard{}, fmt.Errorf("bench: guard suite %q has no samples", suite.Name)
	}
	type res struct {
		act domain.Action
		err error
		d   time.Duration
	}
	results := make([]res, len(suite.Samples))
	sem := make(chan struct{}, o.Concurrency)
	var wg sync.WaitGroup
	for i := range suite.Samples {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			cctx, cancel := context.WithTimeout(ctx, o.Timeout)
			defer cancel()
			start := time.Now()
			a, err := eval(cctx, i)
			results[i] = res{act: a, err: err, d: time.Since(start)}
		}(i)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return domain.Scorecard{}, err
	}
	sc := domain.Scorecard{Detector: detector, Version: version, Suite: suite.Name, SuiteVer: suite.Version,
		Created: uc.Clock.Now(), Threshold: 0, Normalized: true, Samples: len(suite.Samples)}
	scores := map[domain.DetectionID]*domain.DetectionScore{}
	langs := map[string]*domain.LanguageScore{}
	var lat []time.Duration
	for i, r := range results {
		s := suite.Samples[i]
		if r.err != nil {
			sc.Errors++
			continue
		}
		lat = append(lat, r.d)
		var hit bool
		if s.Positive {
			want := s.Expect
			if want == domain.ActionAllow {
				want = domain.ActionBlock
			}
			hit = domain.Stricter(r.act, want) == r.act
		} else {
			hit = r.act > domain.ActionFlag
		}
		d := scores[s.DetectionID]
		if d == nil {
			d = &domain.DetectionScore{ID: s.DetectionID}
			scores[s.DetectionID] = d
		}
		lang := s.Language
		if lang == "" {
			lang = "en"
		}
		l := langs[lang]
		if l == nil {
			l = &domain.LanguageScore{Language: lang}
			langs[lang] = l
		}
		switch {
		case s.Positive && hit:
			d.TP++
			l.TP++
		case s.Positive:
			d.FN++
			l.FN++
			if len(d.Misses) < o.MaxIDs {
				d.Misses = append(d.Misses, s.ID)
			}
		case hit:
			d.FP++
			l.FP++
			if len(d.FalseAlarm) < o.MaxIDs {
				d.FalseAlarm = append(d.FalseAlarm, s.ID)
			}
		default:
			d.TN++
			l.TN++
		}
	}
	for _, d := range scores {
		d.Derive()
		sc.Detections = append(sc.Detections, *d)
	}
	sort.Slice(sc.Detections, func(i, j int) bool { return sc.Detections[i].ID < sc.Detections[j].ID })
	for _, l := range langs {
		if l.TP+l.FN > 0 {
			l.Recall = float64(l.TP) / float64(l.TP+l.FN)
		}
		if l.FP+l.TN > 0 {
			l.FPR = float64(l.FP) / float64(l.FP+l.TN)
		}
		sc.Languages = append(sc.Languages, *l)
	}
	sort.Slice(sc.Languages, func(i, j int) bool { return sc.Languages[i].Language < sc.Languages[j].Language })
	sc.P50, sc.P95, sc.P99 = percentile(lat, 50), percentile(lat, 95), percentile(lat, 99)
	if uc.Store != nil {
		if err := uc.Store.Put(ctx, sc); err != nil {
			return sc, err
		}
	}
	return sc, nil
}
