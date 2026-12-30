package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

// TestForEachCallersKeepTheirStopRule pins how each bounded loop of the
// package stops: how many of its items start when the context is cancelled
// during the first one, and when the first one fails, and what the caller
// then sees. More items than the bound, so most of them wait for a slot.
func TestForEachCallersKeepTheirStopRule(t *testing.T) {
	const items = 12
	boom := errors.New("boom")
	samples := func() (bs []domain.BenchSample, gs []GuardBenchSample, ss []domain.ScanBenchSample) {
		for i := range items {
			id := fmt.Sprintf("s%02d", i)
			bs = append(bs, domain.BenchSample{ID: id, DetectionID: "CG-PI-001", Direction: domain.DirectionPrompt, Content: id})
			gs = append(gs, GuardBenchSample{ID: id, DetectionID: "CG-PI-001"})
			ss = append(ss, domain.ScanBenchSample{ID: id, Path: id})
		}
		return bs, gs, ss
	}
	bench, guard, scan := samples()
	clock := fakes.Clock{T: t0}

	// Every loop here runs all of its items whatever happens to one of them:
	// after a cancellation each item runs with the cancelled context.
	for _, tc := range []struct {
		name string
		// run runs the loop over items items, each of which calls item.
		run func(t *testing.T, ctx context.Context, item func(context.Context) error) error
		// cancelled is whether the loop's caller reports the cancellation
		// as its own error; failed, the error of one item.
		cancelled, failed bool
	}{
		{name: "ExtractParts.Extract", run: func(t *testing.T, ctx context.Context, item func(context.Context) error) error {
			uc := &ExtractParts{Extractors: &fakes.Extractors{Refs: []ports.ExtractorRef{{Name: "x", MediaTypes: []string{"text/*"}}},
				Funcs: map[string]fakes.ExtractorFunc{"x": func(ctx context.Context, _ domain.Part, _ domain.MultimodalLimits) (domain.Extraction, error) {
					return domain.Extraction{}, item(ctx)
				}}}}
			parts := make([]domain.Part, items)
			for i := range parts {
				parts[i] = domain.Part{Data: []byte("text"), MediaType: "text/plain"}
			}
			if out := uc.Extract(ctx, domain.MultimodalPolicy{}, parts); len(out) != items {
				t.Errorf("%d extractions for %d parts", len(out), items)
			}
			return nil
		}},
		{name: "RunCampaign.Run", run: func(t *testing.T, ctx context.Context, item func(context.Context) error) error {
			target := fakes.Target{N: "t", Reply: func([]domain.Turn) (string, error) { return "no", item(ctx) }}
			var in map[string]any
			uc := &RunCampaign{Catalog: testCatalog(t), Clock: clock, IDs: &fakes.IDGen{}, Policy: gateRecorder(&in), MaxProbeErrors: items}
			_, err := uc.Run(ctx, domain.DefaultProfile(), target, campaignProbes(items), nil)
			return err
		}},
		{name: "RunBench.Run", cancelled: true, run: func(_ *testing.T, ctx context.Context, item func(context.Context) error) error {
			uc := &RunBench{Clock: clock, Detectors: &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "d", Detections: []domain.DetectionID{"CG-PI-001"}}},
				Funcs: map[string]fakes.DetectorFunc{"d": func(ctx context.Context, _ domain.Content) (ports.DetectResult, error) {
					return ports.DetectResult{}, item(ctx)
				}}}}
			_, err := uc.Run(ctx, "d", domain.BenchSuite{Name: "s", Samples: bench}, BenchOptions{Warmup: -1, Raw: true})
			return err
		}},
		{name: "RunGuardBench.Run", cancelled: true, run: func(_ *testing.T, ctx context.Context, item func(context.Context) error) error {
			_, err := (&RunGuardBench{Clock: clock}).Run(ctx, "g", "", GuardBenchSuite{Name: "s", Samples: guard},
				func(ctx context.Context, _ int) (domain.Action, error) { return domain.ActionAllow, item(ctx) }, BenchOptions{})
			return err
		}},
		{name: "RunScanBench.Run", cancelled: true, run: func(_ *testing.T, ctx context.Context, item func(context.Context) error) error {
			uc := &RunScanBench{Clock: clock, Scanners: scanFunc(item)}
			_, err := uc.Run(ctx, "all", domain.ScanBenchSuite{Name: "s", IDs: []domain.DetectionID{"CG-SC-001"}, Samples: scan}, ScanBenchOptions{})
			return err
		}},
		{name: "Alerts.Evaluate", cancelled: true, failed: true, run: func(t *testing.T, ctx context.Context, item func(context.Context) error) error {
			var rules []domain.AlertRule
			for i := range items {
				rules = append(rules, domain.AlertRule{Name: fmt.Sprintf("r%02d", i), View: "blocked-calls", Window: time.Hour, Channels: []string{"ops"}})
			}
			r := newAlertRig(t, rules...)
			r.alerts.Notifier = notifyFunc(func(ctx context.Context, _ string, _ domain.Alert) error { return item(ctx) })
			_ = r.decisions.Put(ctx, domain.DecisionEvent{Kind: domain.KindToolCall, Action: domain.ActionBlock, Time: t0})
			fired, err := r.alerts.Evaluate(ctx)
			for i, a := range fired {
				if a.Rule != rules[i].Name {
					t.Errorf("alert %d is %s: alerts come in rule order", i, a.Rule)
				}
			}
			if len(fired) != items {
				t.Errorf("%d of %d rules fired", len(fired), items)
			}
			return err
		}},
		{name: "InspectContent.partTexts", run: func(t *testing.T, ctx context.Context, item func(context.Context) error) error {
			// A policy error is a verdict by the failure mode, not a
			// failed inspection, so the parts keep their texts.
			pol := policyFunc(func(ctx context.Context) (domain.Decision, error) {
				return domain.Decision{Action: domain.ActionAllow}, item(ctx)
			})
			uc := &InspectContent{Catalog: testCatalog(t), Clock: clock, IDs: &fakes.IDGen{}, Detectors: &fakes.Detectors{}, Policy: pol}
			parts := make([]string, items)
			for i := range parts {
				parts[i] = fmt.Sprintf("part %d", i)
			}
			out, ok := uc.partTexts(ctx, domain.DefaultProfile(), domain.Content{Direction: domain.DirectionToolResult}, parts)
			if len(out) != items {
				t.Errorf("%d texts for %d parts", len(out), items)
			}
			if !ok {
				return boom
			}
			return nil
		}},
	} {
		t.Run(tc.name+"/cancelled", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				var started atomic.Int32
				err := tc.run(t, ctx, func(context.Context) error {
					started.Add(1)
					cancel()
					return nil
				})
				synctest.Wait()
				if n := started.Load(); n != items {
					t.Errorf("%d of %d items ran after the cancellation, want all", n, items)
				}
				if errors.Is(err, context.Canceled) != tc.cancelled {
					t.Errorf("error %v, want the cancellation reported: %v", err, tc.cancelled)
				}
			})
		})
		t.Run(tc.name+"/one fails", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var started atomic.Int32
				err := tc.run(t, context.Background(), func(context.Context) error {
					if started.Add(1) == 1 {
						return boom
					}
					return nil
				})
				synctest.Wait()
				if n := started.Load(); n != items {
					t.Errorf("%d of %d items ran after the first failed, want all", n, items)
				}
				if (err != nil) != tc.failed {
					t.Errorf("error %v, want one: %v", err, tc.failed)
				}
			})
		})
	}

	// A detector's windows and the skills the judge rates stop at the
	// cancellation: what did not start is reported as not done, never as
	// clean. One that fails stops nothing.
	t.Run("detectWindowed/cancelled", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			det := &fakes.Detectors{Funcs: map[string]fakes.DetectorFunc{"d": func(ctx context.Context, _ domain.Content) (ports.DetectResult, error) {
				return ports.DetectResult{}, ctx.Err()
			}}}
			_, err := detectWindowed(ctx, det, "d", domain.Content{Body: bytes.Repeat([]byte("a"), items*WindowBytes)}, false)
			want := fmt.Sprintf("a window failed (bytes 0-%d): context canceled", WindowBytes)
			if !errors.Is(err, errWindowFailed) || !errors.Is(err, context.Canceled) || err.Error() != want {
				t.Fatalf("error %q, want %q", err, want)
			}
		})
	})
	t.Run("detectWindowed/one fails", func(t *testing.T) {
		var started atomic.Int32
		det := &fakes.Detectors{Funcs: map[string]fakes.DetectorFunc{"d": func(context.Context, domain.Content) (ports.DetectResult, error) {
			if started.Add(1) == 1 {
				return ports.DetectResult{}, boom
			}
			return ports.DetectResult{Detections: []domain.Detection{{ID: "CG-PI-001", Score: 0.9, Spans: []domain.Span{{Start: 0, End: 1}}}}}, nil
		}}}
		body := bytes.Repeat([]byte("a"), items*WindowBytes)
		res, err := detectWindowed(context.Background(), det, "d", domain.Content{Body: body}, false)
		windows := len(windowBounds(body))
		if n := int(started.Load()); n != windows || !errors.Is(err, boom) {
			t.Fatalf("%d of %d windows ran, error %v", n, windows, err)
		}
		if len(res.Detections) != 1 || len(res.Detections[0].Spans) != windows-1 {
			t.Fatalf("detections %+v, want one with the %d spans of the other windows", res.Detections, windows-1)
		}
		for i, s := range res.Detections[0].Spans[1:] {
			if s.Start <= res.Detections[0].Spans[i].Start {
				t.Fatalf("spans %v are not in window order", res.Detections[0].Spans)
			}
		}
	})
	t.Run("SkillJudging.RunListed/cancelled", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			src := &fakes.SkillSource{Files: map[string][]byte{}}
			for i := range items {
				rel := fmt.Sprintf("s%02d", i)
				src.List = append(src.List, skill(rel))
				for k, v := range texts(rel, "SKILL.md", "scripts/run.sh") {
					src.Files[k] = v
				}
			}
			// The judge answers a second after the cancellation, so the
			// skills that wait for a worker see it first.
			j := &SkillJudging{Source: src, Workers: 2, Judge: judgeFunc(func() ports.JudgeResult {
				cancel()
				time.Sleep(time.Second)
				return judged(domain.JudgeNormal)
			})}
			run := j.Run(ctx, ports.ScanTarget{Kind: "path", Ref: "/work"}, nil, nil)
			var rated int
			for i, jd := range run.Judgments {
				switch {
				case jd.Skill != fmt.Sprintf("s%02d", i):
					t.Errorf("judgment %d is of %s", i, jd.Skill)
				case jd.Status == domain.JudgeJudged:
					rated++ // it was running: its answer is kept
				case jd.Status != domain.JudgeUnavailable || jd.Detail != "the scan was cancelled":
					t.Errorf("a skill that did not start is %+v", jd)
				}
			}
			if len(run.Judgments) != items || rated < 1 || rated > 2 {
				t.Errorf("%d of %d skills rated, want the 1 or 2 that were running", rated, len(run.Judgments))
			}
		})
	})
}

type scanFunc func(context.Context) error

func (scanFunc) Scanners() []ports.ScannerRef { return []ports.ScannerRef{{Name: "s"}} }
func (f scanFunc) Scan(ctx context.Context, _ string, _ ports.ScanTarget) ([]domain.Finding, error) {
	return nil, f(ctx)
}

type policyFunc func(context.Context) (domain.Decision, error)

func (f policyFunc) Decide(ctx context.Context, _ string, _ map[string]any) (domain.Decision, error) {
	return f(ctx)
}

type judgeFunc func() ports.JudgeResult

func (f judgeFunc) Judge(context.Context, ports.JudgeRequest) (ports.JudgeResult, error) {
	return f(), nil
}
func (judgeFunc) Ledger() domain.JudgeLedger { return domain.JudgeLedger{} }
func (judgeFunc) Overhead() int              { return 0 }
