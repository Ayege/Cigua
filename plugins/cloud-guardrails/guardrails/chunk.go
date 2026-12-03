package guardrails

import (
	"context"
	"fmt"
	"sync"
)

const (
	// chunkOverlap is how many characters consecutive chunks share: a payload
	// up to this long is whole in at least one chunk.
	chunkOverlap = 1000
	// maxChunks caps the requests one inspection costs per service API
	// (about 145k characters at 10k per chunk; a guard window is 64 KiB).
	maxChunks = 16
	// parallelCalls bounds the requests one inspection has in flight.
	parallelCalls = 8
)

// chunks splits text into pieces of at most size characters (code points,
// the unit the services limit) that overlap by overlap characters.
func chunks(text string, size, overlap int) []string {
	var out []string
	for {
		end := runeOffset(text, size)
		out = append(out, text[:end])
		if end == len(text) {
			return out
		}
		text = text[runeOffset(text, size-overlap):]
	}
}

// runeOffset is the byte offset of character n of s, or len(s).
func runeOffset(s string, n int) int {
	for i := range s {
		if n == 0 {
			return i
		}
		n--
	}
	return len(s)
}

// capped is chunks with the cap applied: past it the text is not inspected
// in part, the backend fails.
func capped(text string, size int) ([]string, error) {
	parts := chunks(text, size, chunkOverlap)
	if len(parts) > maxChunks {
		return nil, fmt.Errorf("text needs %d chunks, the cap is %d", len(parts), maxChunks)
	}
	return parts, nil
}

// fanOut runs the calls with bounded concurrency. One failing does not stop
// the others, so what they find is kept; the error names the first failure.
func fanOut(ctx context.Context, calls []func(context.Context) error) error {
	errs := make([]error, len(calls))
	sem := make(chan struct{}, parallelCalls)
	var wg sync.WaitGroup
	for i, call := range calls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
				errs[i] = call(ctx)
			case <-ctx.Done():
				errs[i] = ctx.Err()
			}
		}()
	}
	wg.Wait()
	failed := 0
	var first error
	for _, err := range errs {
		if err != nil {
			failed++
			if first == nil {
				first = err
			}
		}
	}
	if failed == 0 {
		return nil
	}
	return fmt.Errorf("%d of %d requests failed, first: %w", failed, len(calls), first)
}
