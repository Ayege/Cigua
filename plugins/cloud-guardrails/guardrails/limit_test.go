package guardrails

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// fakeModeration is an OpenAI moderations endpoint. throttle may answer a
// call itself (return true); otherwise the reply scores "violence" 0.81
// when the input holds "attack".
type fakeModeration struct {
	*httptest.Server
	throttle func(w http.ResponseWriter, n int) bool

	mu     sync.Mutex
	inputs []string
}

func newFakeModeration(t *testing.T) *fakeModeration {
	t.Helper()
	f := &fakeModeration{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Input string `json:"input"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.inputs = append(f.inputs, body.Input)
		n := len(f.inputs)
		f.mu.Unlock()
		if f.throttle != nil && f.throttle(w, n) {
			return
		}
		score := "0.01"
		if strings.Contains(body.Input, "attack") {
			score = "0.81"
		}
		_, _ = w.Write([]byte(`{"results":[{"flagged":false,"category_scores":{"harassment":0.02,"violence":` + score + `}}]}`))
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeModeration) backend() *OpenAIModeration {
	return &OpenAIModeration{BaseURL: f.URL, Key: "k", Model: "omni-moderation-latest"}
}

func (f *fakeModeration) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.inputs...)
}

func throttled(header, value string) func(http.ResponseWriter, int) bool {
	return func(w http.ResponseWriter, _ int) bool {
		w.Header().Set(header, value)
		http.Error(w, `{"error":{"message":"Rate limit reached"}}`, http.StatusTooManyRequests)
		return true
	}
}

func TestThrottledBackendIsNotCalledAgainBeforeRetryAfter(t *testing.T) {
	f := newFakeModeration(t)
	f.throttle = func(w http.ResponseWriter, n int) bool { return n == 1 && throttled("Retry-After", "20")(w, n) }
	oa := f.backend()
	now := time.Unix(1e9, 0)
	oa.limit.clock = func() time.Time { return now }
	if _, err := oa.Check(context.Background(), prompt("text")); err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("first call: %v", err)
	}
	now = now.Add(19 * time.Second)
	for range 3 {
		if _, err := oa.Check(context.Background(), prompt("text")); !errors.Is(err, errBackoff) {
			t.Fatalf("a backend that is backing off must fail, so the coverage rule applies: %v", err)
		}
	}
	if n := len(f.calls()); n != 1 {
		t.Fatalf("the service asked for 20 s of quiet and got %d requests", n)
	}
	now = now.Add(time.Second)
	if _, err := oa.Check(context.Background(), prompt("text")); err != nil || len(f.calls()) != 2 {
		t.Fatalf("after Retry-After the backend is asked again: %v, %d calls", err, len(f.calls()))
	}
}

func TestRetryAfterIsReadAndBounded(t *testing.T) {
	for header, want := range map[string]time.Duration{
		"Retry-After: 3":       3 * time.Second,
		"Retry-After-Ms: 250":  250 * time.Millisecond,
		"Retry-After: 86400":   maxBackoff,
		"Retry-After: -1":      0,
		"Retry-After: soon":    defaultBackoff,
		"X-Other: 1":           defaultBackoff,
		"Retry-After-Ms: 1500": 1500 * time.Millisecond,
	} {
		k, v, _ := strings.Cut(header, ": ")
		if got := retryAfter(http.Header{k: {v}}); got != want {
			t.Errorf("%s: got %v, want %v", header, got, want)
		}
	}
	date := http.Header{"Retry-After": {time.Now().Add(10 * time.Second).UTC().Format(http.TimeFormat)}}
	if got := retryAfter(date); got < 8*time.Second || got > 10*time.Second {
		t.Errorf("HTTP date: got %v", got)
	}
}

func TestThrottledRequestIsRetriedOnceWhenTheDeadlineLeavesRoom(t *testing.T) {
	f := newFakeModeration(t)
	f.throttle = func(w http.ResponseWriter, n int) bool { return n == 1 && throttled("Retry-After-Ms", "5")(w, n) }
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := f.backend().Check(ctx, prompt("an attack"))
	if err != nil || ids(got)[idToxic] != 0.81 || len(f.calls()) != 2 {
		t.Fatalf("want one retry after the 5 ms the service asked for: %v %v, %d calls", ids(got), err, len(f.calls()))
	}
}

func TestThrottledRequestIsNotRetriedPastTheDeadline(t *testing.T) {
	f := newFakeModeration(t)
	f.throttle = throttled("Retry-After", "1")
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := f.backend().Check(ctx, prompt("text"))
	if err == nil || !strings.Contains(err.Error(), "429") || ctx.Err() != nil || len(f.calls()) != 1 {
		t.Fatalf("Retry-After 1 s does not fit a 500 ms deadline: want the 429 at once, got %v after %v, %d calls", err, time.Since(start), len(f.calls()))
	}
}

func TestOpenAIModerationInputIsChunked(t *testing.T) {
	f := newFakeModeration(t)
	got, err := f.backend().Check(context.Background(), prompt(strings.Repeat("é", 24990)+" an attack"))
	if err != nil || ids(got)[idToxic] != 0.81 {
		t.Fatalf("the highest score over the chunks counts: %v %v", ids(got), err)
	}
	calls := f.calls()
	if len(calls) != 3 {
		t.Fatalf("25,000 characters: want 3 requests, got %d", len(calls))
	}
	for _, c := range calls {
		if n := utf8.RuneCountInString(c); n > 10000 || !utf8.ValidString(c) {
			t.Fatalf("request of %d characters", n)
		}
	}
}
