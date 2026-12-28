package app

import (
	"sync/atomic"
	"testing"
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
