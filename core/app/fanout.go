package app

import "sync"

// ForEach calls f(0) to f(n-1), at most limit at a time, and returns when all
// calls have. Each call writes its own result by its index, so what the caller
// puts together afterwards is in the same order on every run.
func ForEach(n, limit int, f func(i int)) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, max(limit, 1))
	for i := range n {
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			f(i)
		})
	}
	wg.Wait()
}
