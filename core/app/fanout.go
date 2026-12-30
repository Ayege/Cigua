package app

import (
	"context"
	"sync"
)

// ForEach calls f(0) to f(n-1), at most limit at a time, and returns when all
// calls have. Each call writes its own result by its index, so what the caller
// puts together afterwards is in the same order on every run. No call is
// left out: a loop that stops early is forEachUntil.
func ForEach(n, limit int, f func(i int)) {
	forEachUntil(context.Background(), n, limit, runAll, func(i int) error {
		f(i)
		return nil
	})
}

// stopRule says when forEachUntil stops starting items. Whatever the rule, an
// item that started is waited for and its result is kept.
type stopRule int

const (
	// runAll starts every item, also after one failed or the context
	// ended: an item that takes the context then ends early on its own.
	// It is the rule of ForEach.
	runAll stopRule = iota + 1
	// stopOnDone starts no item once the context is done.
	stopOnDone
	// stopOnError starts no item once one returned an error. The end of the
	// context does not stop it.
	stopOnError
)

// notRunError is the error of an item that forEachUntil did not start: why it
// stopped, the context's error or the first error an item returned.
type notRunError struct{ why error }

func (e notRunError) Error() string { return e.why.Error() }
func (e notRunError) Unwrap() error { return e.why }

// forEachUntil is ForEach with a stop rule. It calls run for the items 0 to
// n-1, in that order and at most limit at a time (one when limit is below
// 1), and returns when all that started are done. The error at i is what run
// returned for item i, or a notRunError when stop kept the item from
// starting; run keeps its result itself, at index i. Each item has its own
// goroutine, and a panic in one is not caught.
func forEachUntil(ctx context.Context, n, limit int, stop stopRule, run func(i int) error) []error {
	errs := make([]error, n)
	slots := make(chan struct{}, max(limit, 1))
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		first error // the first error in time, for stopOnError
	)
	// stopped is why no further item starts, nil while they do.
	stopped := func() error {
		switch stop {
		case stopOnDone:
			return ctx.Err()
		case stopOnError:
			mu.Lock()
			defer mu.Unlock()
			return first
		}
		return nil
	}
	var done <-chan struct{} // nil blocks: only stopOnDone gives up a wait
	if stop == stopOnDone {
		done = ctx.Done()
	}
	for i := range n {
		select {
		case slots <- struct{}{}:
		case <-done:
		}
		// Asked with the slot held: an item that failed has left its error
		// before it gave its slot up.
		if why := stopped(); why != nil {
			for ; i < n; i++ {
				errs[i] = notRunError{why}
			}
			break
		}
		wg.Go(func() {
			defer func() { <-slots }()
			err := run(i)
			errs[i] = err
			if err != nil {
				mu.Lock()
				if first == nil {
					first = err
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	return errs
}
