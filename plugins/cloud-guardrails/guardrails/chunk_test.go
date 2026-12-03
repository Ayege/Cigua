package guardrails

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"
)

func TestChunksOverlapOnCharacterBoundaries(t *testing.T) {
	text := strings.Repeat("é€日", 40) // 2, 3 and 3 bytes
	got := chunks(text, 50, 10)
	if len(got) != 3 { // characters 0-50, 40-90, 80-120
		t.Fatalf("%d chunks", len(got))
	}
	for i, c := range got {
		if !utf8.ValidString(c) || utf8.RuneCountInString(c) > 50 {
			t.Fatalf("chunk %d: %d characters, valid=%v", i, utf8.RuneCountInString(c), utf8.ValidString(c))
		}
		if i > 0 {
			tail := []rune(got[i-1])
			if !strings.HasPrefix(c, string(tail[len(tail)-10:])) {
				t.Fatalf("chunk %d does not start with the last 10 characters of chunk %d", i, i-1)
			}
		}
	}
	if !strings.HasSuffix(text, got[2]) || !strings.HasPrefix(text, got[0]) {
		t.Fatal("chunks lose text")
	}
	if one := chunks("short", 50, 10); len(one) != 1 || one[0] != "short" {
		t.Fatalf("text within the limit is one chunk: %q", one)
	}
}

func TestCappedRefusesTextOverTheChunkCap(t *testing.T) {
	most := azureChars + (maxChunks-1)*(azureChars-chunkOverlap) // characters maxChunks chunks hold
	if parts, err := capped(strings.Repeat("x", most), azureChars); err != nil || len(parts) != maxChunks {
		t.Fatalf("exactly %d chunks is within the cap: %d %v", maxChunks, len(parts), err)
	}
	if _, err := capped(strings.Repeat("x", most+1), azureChars); err == nil {
		t.Fatal("one chunk over the cap must be an error, not a partial inspection")
	}
}

func TestFanOutBoundsConcurrencyAndRunsEveryCall(t *testing.T) {
	var inflight, peak, ran atomic.Int32
	gate := make(chan struct{})
	calls := make([]func(context.Context) error, 3*parallelCalls)
	for i := range calls {
		calls[i] = func(context.Context) error {
			n := inflight.Add(1)
			for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
			}
			<-gate
			inflight.Add(-1)
			ran.Add(1)
			if i == 1 {
				return errors.New("HTTP 429")
			}
			return nil
		}
	}
	done := make(chan error, 1)
	go func() { done <- fanOut(context.Background(), calls) }()
	for range calls {
		gate <- struct{}{}
	}
	err := <-done
	if err == nil || !strings.Contains(err.Error(), "1 of 24") || !strings.Contains(err.Error(), "429") {
		t.Fatalf("want the failure counted and named: %v", err)
	}
	if ran.Load() != int32(len(calls)) || peak.Load() > parallelCalls {
		t.Fatalf("ran %d of %d, %d at a time (bound %d)", ran.Load(), len(calls), peak.Load(), parallelCalls)
	}
}
