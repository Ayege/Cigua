package main

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestMedian(t *testing.T) {
	for _, tc := range []struct {
		xs   []float64
		want float64
	}{{[]float64{3, 1, 2}, 2}, {[]float64{4, 1, 3, 2}, 2.5}, {[]float64{9}, 9}, {nil, 0}} {
		if got := median(tc.xs); got != tc.want {
			t.Errorf("median(%v) = %v, want %v", tc.xs, got, tc.want)
		}
	}
}

// TestSummarize: each ratio divides by the baseline of the same round and
// caller count, the median round decides (one slow round does not), and
// rows come by caller count, then as the workloads are listed.
func TestSummarize(t *testing.T) {
	var samples []sample
	add := func(round int, workload string, callers int, p95 int) {
		samples = append(samples, sample{round: round, workload: workload, callers: callers, p50: time.Duration(p95/2) * time.Millisecond, p95: time.Duration(p95) * time.Millisecond})
	}
	// The machine is twice as slow in round 1, and round 0 has a noisy guard.
	for r, scale := range []int{1, 2, 1} {
		for _, n := range []int{8, 1} {
			add(r, engine, n, 10*scale*n)
			add(r, baseline, n, 1*scale*n)
			add(r, plugin, n, 2*scale*n)
		}
	}
	samples[0].p95 *= 10 // round 0, guard, 8 callers
	rows := summarize(samples, map[string]float64{plugin: 3, engine: 9})
	var got []string
	for _, r := range rows {
		got = append(got, r.workload)
		if r.workload == baseline && r.ratio != 1 || r.workload == plugin && r.ratio != 2 || r.workload == engine && r.ratio != 10 {
			t.Errorf("%s with %d: ratio %v", r.workload, r.callers, r.ratio)
		}
	}
	if want := []string{baseline, plugin, engine, baseline, plugin, engine}; !reflect.DeepEqual(got, want) || rows[0].callers != 1 || rows[3].callers != 8 {
		t.Fatalf("order %v %+v", got, rows)
	}
	if f := failures(rows); len(f) != 2 || !strings.HasPrefix(f[0], "guard with 1 caller(s): p95 10.00×") {
		t.Fatalf("failures %q, want the guard over 9× for both caller counts", f)
	}
}

// TestSummarizeScalesTheStoreWorkloadAgainstItself (B388): the store
// workload's limit is its p95 with several callers over its own p95 with one
// in the same round, the median round decides, and a workload without a
// store row has none.
func TestSummarizeScalesTheStoreWorkloadAgainstItself(t *testing.T) {
	var samples []sample
	add := func(round int, workload string, callers int, p95 time.Duration) {
		samples = append(samples, sample{round: round, workload: workload, callers: callers, p95: p95})
	}
	// Serialized, as before the fix: eight callers wait eight fsyncs. Round 2
	// is a slow disk for both caller counts, which cancels.
	for r, fsync := range []time.Duration{time.Millisecond, time.Millisecond, 4 * time.Millisecond} {
		for _, n := range []int{1, 8} {
			add(r, baseline, n, time.Microsecond)
			add(r, local, n, fsync*time.Duration(n))
		}
	}
	rows := summarize(samples, map[string]float64{local: 4})
	var store row
	for _, r := range rows {
		if r.workload == local && r.callers == 8 {
			store = r
		}
		if r.workload == local && r.callers == 1 && r.scale != 0 {
			t.Errorf("one caller has no scaling, got %v", r.scale)
		}
	}
	if store.scale != 8 {
		t.Fatalf("scaling %v, want 8", store.scale)
	}
	if f := failures(rows); len(f) != 1 || !strings.Contains(f[0], "store with 8 callers: p95 8.00× its p95 with one caller, limit 4.00×") {
		t.Fatalf("failures %q", f)
	}
	// Callers that share an fsync stay near one.
	for i := range samples {
		if samples[i].workload == local && samples[i].callers == 8 {
			samples[i].p95 /= 5
		}
	}
	if f := failures(summarize(samples, map[string]float64{local: 4})); len(f) != 0 {
		t.Fatalf("failures %q for callers that share an fsync", f)
	}
	if f := failures(summarize(samples, map[string]float64{})); len(f) != 0 {
		t.Fatalf("a workload with no limit failed: %q", f)
	}
}

// TestBatch: every call is timed once, split among the callers, and a
// failed call is the batch's error.
func TestBatch(t *testing.T) {
	lat, err := batch(context.Background(), func(context.Context) error { time.Sleep(time.Millisecond); return nil }, 10, 3)
	if err != nil || len(lat) != 10 || slices.Min(lat) < time.Millisecond {
		t.Fatalf("lat %v err %v", lat, err)
	}
	boom := errors.New("boom")
	if _, err := batch(context.Background(), func(context.Context) error { return boom }, 4, 2); !errors.Is(err, boom) {
		t.Fatalf("err %v, want boom", err)
	}
}

// TestRun drives the real workloads briefly, with no limits: the harness
// starts the detector and the guard, and the guard allows the clean request.
func TestRun(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a guard")
	}
	var out bytes.Buffer
	if err := run(&out, 1, 8, 2, nil); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{baseline, plugin, engine, "RESULT: PASS"} {
		if !strings.Contains(out.String(), w) {
			t.Fatalf("report lacks %q:\n%s", w, out.String())
		}
	}
}
