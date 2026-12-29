package app

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strconv"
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
	// injection (10,460 bytes, jailbreak-cls at the revision Bench pins)
	// with margin. A 1 KiB overlap would cut a
	// longer payload on a boundary in every window. The cost is about a
	// third more windows for content over 64 KiB (a 48 KiB step, not 63).
	windowOverlap = 16 << 10
	// windowParallel bounds concurrent calls to one detector for one body.
	windowParallel = 4
	// maxDeadlineFactor caps how far the per-detector deadline grows with
	// the number of windows: content of more than ten windows (about
	// 480 KiB) needs a plugin that answers windows side by side.
	maxDeadlineFactor = 10
	// GroundingBytes is the most grounding context sent with one detector
	// call (ADR-0015). Every window carries the grounding, so a whole
	// context multiplied with the window count and could pass a plugin's
	// gRPC receive limit (Python SDK 8 MiB, Go 4 MiB), which failed every
	// call. The ml-detectors NLI pipeline reads less than this anyway: the
	// head of the context that fits beside a response window in 512 tokens.
	GroundingBytes = WindowBytes
	// QueryBytes is the longest query sent with one detector call, its head.
	// A question is short, and every window carries it. Bedrock reads 1,000
	// characters of it, at most 4,000 bytes.
	QueryBytes = 8 << 10
	// AttributeBytes is the longest attribute value sent with one detector
	// call: a longer one goes as its head (capAttributes). Every
	// window carries the attributes, so a long value, such as a model or
	// tool name a client chose, multiplied with the window count and alone
	// could pass a plugin's gRPC receive limit, which failed every call.
	// Two windows hold a profile's topic list at the CRD's limits (256
	// topics of 256 bytes). The Scan API refuses attributes that together
	// pass it.
	AttributeBytes = 2 * WindowBytes
)

// AttrGroundingTruncated is set on a detector call whose grounding context
// was cut to GroundingBytes: its value is the full context's length in
// bytes. A plugin that cannot judge a response against part of the context
// reports its grounding id unchecked (ADR-0046), and the failure mode
// applies. The guard owns the attribute: a caller's value is dropped.
const AttrGroundingTruncated = "grounding_truncated"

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
// one per window, up to maxDeadlineFactor (ADR-0015 amendment). A
// plugin that answers one window within the deadline then finishes in time
// even when it answers the windows one after another, as it does when short
// of CPU; a failed window blocks whatever the failure mode (T129). The
// longer wait costs time only when the plugin is slow, and the cap bounds it.
func deadlineFactor(n int) int {
	if n <= WindowBytes {
		return 1
	}
	step := WindowBytes - windowOverlap
	return min(maxDeadlineFactor, (n+step-1)/step)
}

// capGrounding cuts the query of c to QueryBytes and its grounding context
// to its first GroundingBytes, each on a UTF-8 boundary, and then sets AttrGroundingTruncated to the full
// length; a value of the attribute that c already holds is dropped. The
// attributes are copied before a change: detectors share them.
//
// The head is kept, as the detectors keep it when they truncate: a context
// cut short supports fewer responses, so a grounding check flags more, not
// less (ADR-0015 amendment).
func capGrounding(c domain.Content) domain.Content {
	c.Query = domain.CutUTF8(c.Query, QueryBytes)
	_, claimed := c.Attributes[AttrGroundingTruncated]
	cut := len(c.Grounding) > GroundingBytes
	if !cut && !claimed {
		return c
	}
	attrs := make(map[string]string, len(c.Attributes)+1)
	for k, v := range c.Attributes {
		if k != AttrGroundingTruncated {
			attrs[k] = v
		}
	}
	if cut {
		attrs[AttrGroundingTruncated] = strconv.Itoa(len(c.Grounding))
		c.Grounding = domain.CutUTF8(c.Grounding, GroundingBytes)
	}
	c.Attributes = attrs
	return c
}

// capAttributes cuts each attribute value of c longer than AttributeBytes
// to its head, on a UTF-8 boundary. The attributes are copied before
// a change: detectors share them. Only the detector calls get the cut
// values: the decision and its records keep the whole attributes.
func capAttributes(c domain.Content) domain.Content {
	var attrs map[string]string
	for k, v := range c.Attributes {
		if len(v) <= AttributeBytes {
			continue
		}
		if attrs == nil {
			attrs = maps.Clone(c.Attributes)
		}
		attrs[k] = domain.CutUTF8(v, AttributeBytes)
	}
	if attrs != nil {
		c.Attributes = attrs
	}
	return c
}

// errWindowFailed marks a windowed answer in which a window failed. The
// detector failed: the failure mode applies, and content over one window
// blocks whatever the mode (T129). What the other windows found still
// counts, as for a late answer: it can only make the verdict stricter.
var errWindowFailed = errors.New("a window failed")

// detectWindowed runs a detector over c window by window and merges the
// detections per id (highest score wins; spans are shifted to body offsets).
// Any failing window fails the detector (errWindowFailed): partial
// inspection is not reported as a clean result, but the detections of the
// other windows are returned with the error. Coverage gaps (ADR-0046) merge
// too: skipped ranges move to body offsets, and an id left unchecked in any
// window is unchecked. An id is checked when every window says so.
func detectWindowed(ctx context.Context, r ports.DetectorRunner, name string, c domain.Content, normalize bool) (ports.DetectResult, error) {
	c = capAttributes(capGrounding(c))
	bounds := windowBounds(c.Body)
	if len(bounds) == 1 {
		return detectNormalized(ctx, r, name, c, normalize)
	}
	results := make([]ports.DetectResult, len(bounds))
	// A window that did not start before the deadline failed.
	errs := forEachUntil(ctx, len(bounds), windowParallel, stopOnDone, func(i int) (err error) {
		w := c
		w.Body = c.Body[bounds[i][0]:bounds[i][1]]
		w.Origins = originsWithin(c.Origins, bounds[i][0], bounds[i][1])
		results[i], err = detectNormalized(ctx, r, name, w, normalize)
		return err
	})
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
		if i == 0 {
			out.Checked = res.Checked
		} else {
			out.Checked = commonIDs(out.Checked, res.Checked)
		}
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
