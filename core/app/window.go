package app

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"unicode/utf8"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Windowed detection (threat T129, ADR-0015).
//
// Detector plugins have message-size limits and per-call deadlines. One call
// with a multi-megabyte body fails, and under a fail-open failure mode the
// content would pass uninspected: padding becomes a bypass. Content larger
// than one window is therefore split into overlapping windows, each sent as
// its own Detect call, and the results merged. A detector that still fails
// on such content blocks it (policies/rego/cigua/runtime.rego).
const (
	// WindowBytes is the largest body sent to a detector in one call.
	WindowBytes = 64 << 10
	// windowOverlap is repeated between neighbours so a payload on a
	// boundary is seen whole by one of them: any span up to this long is
	// inside one window wherever it starts. It covers the longest known
	// injection (10,460 bytes, jailbreak-cls at the revision Bench pins;
	// measured 2026-12-07, B187) with margin. It was 1 KiB, which cut a
	// longer payload on a boundary in every window. The cost is about a
	// third more windows for content over 64 KiB (a 48 KiB step, not 63).
	windowOverlap = 16 << 10
	// windowParallel bounds concurrent calls to one detector for one body.
	windowParallel = 4
	// maxDeadlineFactor caps how far the per-detector deadline grows with
	// the number of windows: content of more than ten windows (about
	// 480 KiB) needs a plugin that answers windows side by side.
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

// deadlineFactor is how many per-detector deadlines a body of n bytes gets:
// one per window, up to maxDeadlineFactor (B233). A plugin that answers one
// window within the deadline then finishes in time even when it answers the
// windows one after another, as it does when short of CPU. One deadline per
// windowParallel windows assumed four windows took as long as one, and a
// 512 KiB document was blocked on a 2-vCPU runner (a failed window blocks
// whatever the failure mode, T129). The longer wait costs time only when the
// plugin is slow, and the cap bounds it.
func deadlineFactor(n int) int {
	if n <= WindowBytes {
		return 1
	}
	step := WindowBytes - windowOverlap
	return min(maxDeadlineFactor, (n+step-1)/step)
}

// errWindowFailed marks a windowed answer in which a window failed. The
// detector failed: the failure mode applies, and content over one window
// blocks whatever the mode (T129). What the other windows found still
// counts, as for a late answer (B94): it can only make the verdict stricter.
var errWindowFailed = errors.New("a window failed")

// detectWindowed runs a detector over c window by window and merges the
// detections per id (highest score wins; spans are shifted to body offsets).
// Any failing window fails the detector (errWindowFailed): partial
// inspection is not reported as a clean result, but the detections of the
// other windows are returned with the error. Coverage gaps (ADR-0046) merge
// too: skipped ranges move to body offsets, and an id left unchecked in any
// window is unchecked.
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
	var failed error
	idx := map[domain.DetectionID]int{}
	for i, res := range results {
		if errs[i] != nil {
			if failed == nil {
				failed = fmt.Errorf("%w (bytes %d-%d): %w", errWindowFailed, bounds[i][0], bounds[i][1], errs[i])
			}
			continue
		}
		out.Unchecked = unionIDs(out.Unchecked, res.Unchecked)
		out.Uninspected = append(out.Uninspected, shiftUninspected(res.Uninspected, bounds[i][0])...)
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
	return out, failed
}
