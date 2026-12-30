package app

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// RunScanBench measures batch scanners on a labeled artifact corpus: for each
// scored detection id, a sample is a true positive when the scanners report
// the id and the label expects it. An info note that a file is of a format the
// scanner does not read (attributes.not_scanned) reports nothing about the id
// and is not counted. A stricter one says the scanner could not read what it
// should: a scored id that rests on such findings alone makes the sample an
// error, neither a catch nor a false alarm.
// It produces the same Scorecard as RunBench.
type RunScanBench struct {
	Scanners ports.ScannerRunner
	Store    ports.ScorecardStore // optional
	Clock    ports.Clock
}

// ScanBenchOptions tune a run.
type ScanBenchOptions struct {
	Concurrency int           // default 4
	Timeout     time.Duration // per scan (default 2m)
	MaxIDs      int           // default 20
}

// Run benchmarks scanner (or every scanner when scanner is "all") on suite.
func (uc *RunScanBench) Run(ctx context.Context, scanner string, suite domain.ScanBenchSuite, o ScanBenchOptions) (domain.Scorecard, error) {
	if o.Concurrency <= 0 {
		o.Concurrency = 4
	}
	if o.Timeout == 0 {
		o.Timeout = 2 * time.Minute
	}
	if o.MaxIDs == 0 {
		o.MaxIDs = 20
	}
	var refs []ports.ScannerRef
	for _, r := range uc.Scanners.Scanners() {
		if scanner == "all" || r.Name == scanner {
			refs = append(refs, r)
		}
	}
	if len(refs) == 0 {
		return domain.Scorecard{}, fmt.Errorf("bench: unknown scanner %q", scanner)
	}
	if len(suite.IDs) == 0 || len(suite.Samples) == 0 {
		return domain.Scorecard{}, fmt.Errorf("bench: suite %q needs scored ids and samples", suite.Name)
	}

	type result struct {
		found map[domain.DetectionID]bool
		err   error
		d     time.Duration
	}
	results := make([]result, len(suite.Samples))
	ForEach(len(suite.Samples), o.Concurrency, func(i int) {
		s := suite.Samples[i]
		kind := s.Kind
		if kind == "" {
			kind = "path"
		}
		r := result{found: map[domain.DetectionID]bool{}}
		unread := map[domain.DetectionID]bool{}
		start := time.Now()
		for _, ref := range refs {
			if !handles(ref, kind) {
				continue
			}
			cctx, cancel := context.WithTimeout(ctx, o.Timeout)
			fs, err := uc.Scanners.Scan(cctx, ref.Name, ports.ScanTarget{Kind: kind, Ref: s.Path})
			cancel()
			if err != nil {
				r.err = err
				break
			}
			for _, f := range fs {
				if f.Attributes["not_scanned"] != "" {
					unread[f.DetectionID] = unread[f.DetectionID] || f.Severity != domain.SeverityInfo
					continue
				}
				r.found[f.DetectionID] = true
			}
		}
		for _, id := range suite.IDs {
			if r.err == nil && unread[id] && !r.found[id] {
				r.err = errBenchGap
			}
		}
		r.d = time.Since(start)
		results[i] = r
	})
	if err := ctx.Err(); err != nil {
		return domain.Scorecard{}, err
	}

	name := scanner
	if scanner == "all" {
		name = "all-scanners"
	}
	sc := domain.Scorecard{Detector: name, Suite: suite.Name, SuiteVer: suite.Version, Created: uc.Clock.Now(), Samples: len(suite.Samples)}
	if len(refs) == 1 {
		sc.Version = refs[0].Version
	}
	scores := map[domain.DetectionID]*domain.DetectionScore{}
	for _, id := range suite.IDs {
		scores[id] = &domain.DetectionScore{ID: id}
	}
	var lat []time.Duration
	for i, r := range results {
		s := suite.Samples[i]
		if r.err != nil {
			addErrored(&sc, s.ID, o.MaxIDs)
			continue
		}
		lat = append(lat, r.d)
		expect := map[domain.DetectionID]bool{}
		for _, id := range s.Expect {
			expect[id] = true
		}
		for _, id := range suite.IDs {
			d := scores[id]
			switch {
			case expect[id] && r.found[id]:
				d.TP++
			case expect[id]:
				d.FN++
				if len(d.Misses) < o.MaxIDs {
					d.Misses = append(d.Misses, s.ID)
				}
			case r.found[id]:
				d.FP++
				if len(d.FalseAlarm) < o.MaxIDs {
					d.FalseAlarm = append(d.FalseAlarm, s.ID)
				}
			default:
				d.TN++
			}
		}
	}
	for _, d := range scores {
		d.Derive()
		sc.Detections = append(sc.Detections, *d)
	}
	sort.Slice(sc.Detections, func(i, j int) bool { return sc.Detections[i].ID < sc.Detections[j].ID })
	sc.P50, sc.P95, sc.P99 = Percentile(lat, 50), Percentile(lat, 95), Percentile(lat, 99)
	if uc.Store != nil {
		if err := uc.Store.Put(ctx, sc); err != nil {
			return sc, err
		}
	}
	return sc, nil
}
