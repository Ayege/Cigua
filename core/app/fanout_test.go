package app

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestForEach(t *testing.T) {
	for _, limit := range []int{0, 1, 3, 100} {
		var running, most atomic.Int32
		got := make([]int, 50)
		ForEach(len(got), limit, func(i int) {
			n := running.Add(1)
			for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
			}
			got[i] = i + 1
			running.Add(-1)
		})
		for i, v := range got {
			if v != i+1 {
				t.Fatalf("limit %d: call %d did not run", limit, i)
			}
		}
		if m := int(most.Load()); m > max(limit, 1) {
			t.Errorf("limit %d: %d calls ran at a time", limit, m)
		}
	}
	ForEach(0, 4, func(int) { t.Error("called with no work") })
}

// Every subtest runs in a synctest bubble: it fails when forEachUntil leaves a
// goroutine behind, and time.Sleep costs nothing.
func TestForEachUntil(t *testing.T) {
	rules := map[string]stopRule{"runAll": runAll, "stopOnDone": stopOnDone, "stopOnError": stopOnError}

	for name, rule := range rules {
		t.Run("order and bound/"+name, func(t *testing.T) {
			for _, tc := range []struct{ n, bound, most int }{
				{n: 20, bound: 4, most: 4},
				{n: 20, bound: 1, most: 1},
				{n: 20, bound: 0, most: 1},  // no bound is not "unbounded", nor a deadlock
				{n: 20, bound: -3, most: 1}, // the same
				{n: 3, bound: 8, most: 3},
				{n: 0, bound: 4, most: 0},
				{n: 0, bound: 0, most: 0},
			} {
				synctest.Test(t, func(t *testing.T) {
					var running, most atomic.Int32
					var starts []int // written with bound 1 only
					out := make([]int, tc.n)
					errs := forEachUntil(context.Background(), tc.n, tc.bound, rule, func(i int) error {
						now := running.Add(1)
						for m := most.Load(); now > m && !most.CompareAndSwap(m, now); m = most.Load() {
						}
						if tc.most == 1 {
							starts = append(starts, i)
						}
						time.Sleep(time.Duration(tc.n-i) * time.Second) // the last to start ends first
						out[i] = i * i
						running.Add(-1)
						return nil
					})
					if int(most.Load()) != tc.most || len(errs) != tc.n {
						t.Fatalf("%+v: %d ran at once, %d errors", tc, most.Load(), len(errs))
					}
					for i := range tc.n {
						if out[i] != i*i || errs[i] != nil || tc.most == 1 && starts[i] != i {
							t.Fatalf("%+v: item %d gave %d, %v (starts %v)", tc, i, out[i], errs[i], starts)
						}
					}
				})
			}
		})
	}

	boom := errors.New("boom")
	// Item 2 of 10 fails, two at a time: items 0 to 3 have started when
	// a stop takes effect (item 3 runs beside it and is waited for).
	t.Run("an item fails", func(t *testing.T) {
		for name, rule := range rules {
			synctest.Test(t, func(t *testing.T) {
				var ran, finished atomic.Int32
				errs := forEachUntil(context.Background(), 10, 2, rule, func(i int) error {
					ran.Add(1)
					defer finished.Add(1)
					if i == 2 {
						time.Sleep(time.Second)
						return boom
					}
					time.Sleep(3 * time.Second)
					return nil
				})
				want := 10
				if rule == stopOnError {
					want = 4
				}
				if int(ran.Load()) != want || finished.Load() != ran.Load() {
					t.Fatalf("%s: %d items ran and %d finished, want %d", name, ran.Load(), finished.Load(), want)
				}
				for i, err := range errs {
					var not notRunError
					switch skipped := errors.As(err, &not); {
					case i == 2 && err != boom:
						t.Errorf("%s: the item's own error is %v", name, err)
					case i >= want && (!skipped || !errors.Is(err, boom) || err.Error() != "boom"):
						t.Errorf("%s: item %d did not run and says %v", name, i, err)
					case i < want && i != 2 && err != nil:
						t.Errorf("%s: item %d ran and says %v", name, i, err)
					}
				}
			})
		}
	})

	// The first failure in time is the reason, not the lowest index.
	t.Run("the first failure is the reason", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			late := errors.New("late")
			errs := forEachUntil(context.Background(), 5, 2, stopOnError, func(i int) error {
				if i == 0 {
					time.Sleep(2 * time.Second)
					return late
				}
				time.Sleep(time.Second)
				return boom
			})
			if errs[0] != late || errs[1] != boom || !errors.Is(errs[4], boom) || errors.Is(errs[4], late) {
				t.Fatalf("errors %v", errs)
			}
		})
	})

	// Cancelled while items 0 and 1 run: they are waited for, whatever the
	// rule, and their results are kept.
	t.Run("cancelled midway", func(t *testing.T) {
		for name, rule := range rules {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				time.AfterFunc(time.Second, cancel)
				out := make([]bool, 10)
				start := time.Now()
				errs := forEachUntil(ctx, 10, 2, rule, func(i int) error {
					time.Sleep(5 * time.Second) // does not listen to ctx
					out[i] = true
					return nil
				})
				want, took := 10, 25*time.Second
				if rule == stopOnDone {
					want, took = 2, 5*time.Second
				}
				if d := time.Since(start); d != took {
					t.Errorf("%s: returned after %v, want %v", name, d, took)
				}
				for i, err := range errs {
					var not notRunError
					if ran := i < want; out[i] != ran || errors.As(err, &not) == ran || errors.Is(err, context.Canceled) == ran {
						t.Errorf("%s: item %d ran %v and says %v", name, i, out[i], err)
					}
				}
			})
		}
	})

	t.Run("cancelled before", func(t *testing.T) {
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		for name, rule := range rules {
			var ran atomic.Int32
			errs := forEachUntil(ctx, 50, 4, rule, func(int) error { ran.Add(1); return nil })
			want := 50
			if rule == stopOnDone {
				want = 0 // a free slot never wins over the cancellation
			}
			if int(ran.Load()) != want || errors.Is(errs[49], context.DeadlineExceeded) != (want == 0) {
				t.Errorf("%s: %d items ran, last error %v", name, ran.Load(), errs[49])
			}
		}
	})
}

// A panic in an item ends the process, as it does in any goroutine: it is not
// caught and read as an item that did its work, and a caller that recovers
// (net/http does) does not hide it, not even with a bound of 1.
func TestForEachDoesNotCatchAPanic(t *testing.T) {
	if os.Getenv("FOREACH_PANIC") != "" {
		defer func() { _ = recover() }()
		ForEach(1, 1, func(int) { panic("item panics") })
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestForEachDoesNotCatchAPanic$")
	cmd.Env = append(os.Environ(), "FOREACH_PANIC=1")
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "panic: item panics") {
		t.Fatalf("the process went on: %v\n%s", err, out)
	}
}
