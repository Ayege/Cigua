package guardrails

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"sync"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
)

const (
	// chunkChars is the most characters one request carries (B44):
	//   - Azure AI Content Safety: the documented limit of text analysis,
	//     and of a Prompt Shields prompt with its documents together;
	//   - Google Model Armor: its filters read at most 65,536 tokens (about
	//     4 characters each); 10,000 characters are at most 40,000 bytes,
	//     under the limit even at one token per byte;
	//   - AWS Bedrock ApplyGuardrail: 10 text units of 1,000 characters,
	//     under the smallest per-request quota of any policy (25 text units);
	//   - OpenAI Moderation: no documented limit, and long inputs are
	//     throttled.
	// Past a service's limit the request fails or reports text it did not
	// read, and the backend fails: it never reads as clean.
	chunkChars = 10000
	// bedrockGroundedChars is the chunk with a grounding source: contextual
	// grounding takes a response of at most 5 text units.
	bedrockGroundedChars = 5000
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

// check is one request to a service: what it found, or why it failed.
type check func(context.Context) ([]*pluginv1.Detection, error)

// perChunk runs each request on each chunk of text (capped, at most size
// characters each) and collects what they found.
func perChunk(ctx context.Context, text string, size int, requests ...func(ctx context.Context, part string) ([]*pluginv1.Detection, error)) ([]*pluginv1.Detection, error) {
	parts, err := capped(text, size)
	if err != nil {
		return nil, err
	}
	var calls []check
	for _, part := range parts {
		for _, request := range requests {
			calls = append(calls, func(ctx context.Context) ([]*pluginv1.Detection, error) { return request(ctx, part) })
		}
	}
	return collect(ctx, calls)
}

// collect runs the checks, a bounded number at a time, and returns what they
// found together: each id and message once, at its highest score, so
// overlapping chunks do not repeat a finding. One failing does not stop the
// others, and what was found is kept; the error names the first failure.
func collect(ctx context.Context, calls []check) ([]*pluginv1.Detection, error) {
	found := make([][]*pluginv1.Detection, len(calls))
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
				found[i], errs[i] = call(ctx)
			case <-ctx.Done():
				errs[i] = ctx.Err()
			}
		}()
	}
	wg.Wait()
	out := slices.Concat(found...)
	slices.SortFunc(out, func(a, b *pluginv1.Detection) int {
		return cmp.Or(cmp.Compare(a.DetectionId, b.DetectionId), cmp.Compare(a.Message, b.Message), cmp.Compare(b.Score, a.Score))
	})
	out = slices.CompactFunc(out, func(a, b *pluginv1.Detection) bool {
		return a.DetectionId == b.DetectionId && a.Message == b.Message
	})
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
		return out, nil
	}
	return out, fmt.Errorf("%d of %d requests failed, first: %w", failed, len(calls), first)
}
