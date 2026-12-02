package app

import (
	"context"
	"sync"
	"unicode/utf8"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
)

// Windowed detection (threat T129, ADR-0015).
//
// Detector plugins have message-size limits and per-call deadlines. One call
// with a multi-megabyte body fails, and under a fail-open failure mode the
// content would pass uninspected: padding becomes a bypass. Content larger
// than one window is therefore split into overlapping windows, each sent as
// its own Detect call, and the results merged. A detector that still fails
// on such content blocks it (policies/rego/thureon/runtime.rego).
const (
	// WindowBytes is the largest body sent to a detector in one call.
	WindowBytes = 64 << 10
	// windowOverlap is repeated between neighbours so a payload on a
	// boundary is seen whole by one of them.
	windowOverlap = 1 << 10
	// windowParallel bounds concurrent calls to one detector for one body.
	windowParallel = 4
	// maxDeadlineFactor caps how far the per-detector deadline grows with
	// the number of windows.
	maxDeadlineFactor = 10
)

// windowBounds returns [start, end) offsets covering body, cut on UTF-8
// boundaries.
func windowBounds(body []byte) [][2]int {
	if len(body) <= WindowBytes {
		return [][2]int{{0, len(body)}}
	}
	var out [][2]int
	for start := 0; start < len(body); {
		end := min(start+WindowBytes, len(body))
		for end < len(body) && end > start && !utf8.RuneStart(body[end]) {
			end--
		}
		out = append(out, [2]int{start, end})
		if end == len(body) {
			break
		}
		next := end - windowOverlap
		for next > start && !utf8.RuneStart(body[next]) {
			next--
		}
		if next <= start {
			next = end
		}
		start = next
	}
	return out
}

// deadlineFactor is how many per-detector deadlines a body of n bytes gets.
func deadlineFactor(n int) int {
	if n <= WindowBytes {
		return 1
	}
	w := (n + WindowBytes - windowOverlap - 1) / (WindowBytes - windowOverlap)
	return max(1, min(maxDeadlineFactor, (w+windowParallel-1)/windowParallel))
}

// detectWindowed runs a detector over c window by window and merges the
// detections per id (highest score wins; spans are shifted to body offsets).
// Any failing window fails the detector: partial inspection is not reported
// as a clean result.
func detectWindowed(ctx context.Context, r ports.DetectorRunner, name string, c domain.Content, normalize bool) (ports.DetectResult, error) {
	bounds := windowBounds(c.Body)
	if len(bounds) == 1 {
		return detectNormalized(ctx, r, name, c, normalize)
	}
	results := make([]ports.DetectResult, len(bounds))
	errs := make([]error, len(bounds))
	sem := make(chan struct{}, windowParallel)
	var wg sync.WaitGroup
	for i, b := range bounds {
		wg.Add(1)
		go func(i int, b [2]int) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				errs[i] = ctx.Err()
				return
			}
			w := c
			w.Body = c.Body[b[0]:b[1]]
			results[i], errs[i] = detectNormalized(ctx, r, name, w, normalize)
		}(i, b)
	}
	wg.Wait()
	var out ports.DetectResult
	idx := map[domain.DetectionID]int{}
	for i, res := range results {
		if errs[i] != nil {
			return ports.DetectResult{}, errs[i]
		}
		for _, d := range res.Detections {
			for j := range d.Spans {
				d.Spans[j].Start += bounds[i][0]
				d.Spans[j].End += bounds[i][0]
			}
			if k, ok := idx[d.ID]; ok {
				m := &out.Detections[k]
				m.Spans = append(m.Spans, d.Spans...)
				if d.Score > m.Score {
					m.Score, m.Message = d.Score, d.Message
				}
				continue
			}
			idx[d.ID] = len(out.Detections)
			out.Detections = append(out.Detections, d)
		}
	}
	// Per-window redacted bodies cannot be stitched back together; redaction
	// of windowed content uses the merged spans.
	return out, nil
}
