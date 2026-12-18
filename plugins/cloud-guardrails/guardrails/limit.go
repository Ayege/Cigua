package guardrails

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const (
	// defaultBackoff applies to a 429 or 503 without Retry-After.
	defaultBackoff = time.Second
	// maxBackoff bounds the circuit: the service is asked again at least this often.
	maxBackoff = 30 * time.Second
	// maxRetryWait is the longest a request waits for its one retry, and
	// retryRoom what the deadline must leave after the wait.
	maxRetryWait = 2 * time.Second
	retryRoom    = 100 * time.Millisecond
)

var errBackoff = errors.New("backing off after HTTP 429 or 503")

// statusError is a reply outside 2xx.
type statusError struct {
	code    int
	body    []byte
	backoff time.Duration // what a 429 or 503 asked for
}

func (e *statusError) Error() string { return fmt.Sprintf("HTTP %d: %.200s", e.code, e.body) }

func (e *statusError) throttled() bool {
	return e.code == http.StatusTooManyRequests || e.code == http.StatusServiceUnavailable
}

// retryAfter reads Retry-After-Ms, then Retry-After (seconds or a date).
func retryAfter(h http.Header) time.Duration {
	d := defaultBackoff
	if ms, err := strconv.Atoi(h.Get("Retry-After-Ms")); err == nil {
		d = time.Duration(ms) * time.Millisecond
	} else if s, err := strconv.Atoi(h.Get("Retry-After")); err == nil {
		d = time.Duration(s) * time.Second
	} else if at, err := http.ParseTime(h.Get("Retry-After")); err == nil {
		d = time.Until(at)
	}
	return min(max(d, 0), maxBackoff)
}

// httpClient is shared by the backends; the guard's deadline is the context.
// It follows no redirect: a cloud API never needs one, and a redirect would
// carry the content, and a token the host keeps, somewhere new. A 3xx is a
// failed request.
var httpClient = &http.Client{Timeout: 10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// do sends req and returns the body of a 2xx reply.
func do(req *http.Request) ([]byte, error) {
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		return nil, &statusError{code: resp.StatusCode, body: b, backoff: retryAfter(resp.Header)}
	}
	return b, nil
}

// circuit is the rate-limit state of one quota. After a 429 or 503 it is
// open for the time the service asked: requests fail without a call, so the
// throttled API is left alone and the failure is reported at once.
type circuit struct {
	mu    sync.Mutex
	until time.Time
	clock func() time.Time // test clock; nil is time.Now
}

func (c *circuit) now() time.Time {
	if c.clock != nil {
		return c.clock()
	}
	return time.Now()
}

// open returns how long the circuit stays open (0: closed).
func (c *circuit) open() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return max(c.until.Sub(c.now()), 0)
}

func (c *circuit) trip(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if until := c.now().Add(d); until.After(c.until) {
		c.until = until
	}
}

// circuits keeps one circuit per quota, by name, for a service that limits
// its operations separately: a 429 on one leaves the others alone (B98).
type circuits struct {
	mu     sync.Mutex
	byName map[string]*circuit
	clock  func() time.Time // test clock of the circuits; nil is time.Now
}

func (c *circuits) get(name string) *circuit {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byName == nil {
		c.byName = map[string]*circuit{}
	}
	k, ok := c.byName[name]
	if !ok {
		k = &circuit{clock: c.clock}
		c.byName[name] = k
	}
	return k
}

// roomToWait reports a wait short enough for a retry within the deadline.
func roomToWait(ctx context.Context, wait time.Duration) bool {
	if wait > maxRetryWait {
		return false
	}
	deadline, ok := ctx.Deadline()
	return !ok || time.Until(deadline) >= wait+retryRoom
}

// postJSON posts body as JSON. While the circuit is open it fails without a
// call. A throttled request is sent once more, after the wait the service
// asked for, only when the deadline leaves room.
func (c *circuit) postJSON(ctx context.Context, u string, body any, headers map[string]string, sign func(*http.Request, []byte) error) ([]byte, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	if wait := c.open(); wait > 0 {
		return nil, fmt.Errorf("%w: next request in %s", errBackoff, wait.Round(time.Millisecond))
	}
	raw, wait, err := c.send(ctx, u, b, headers, sign)
	if wait < 0 || !roomToWait(ctx, wait) {
		return raw, err
	}
	select {
	case <-time.After(wait):
	case <-ctx.Done():
		return nil, err
	}
	raw, _, err = c.send(ctx, u, b, headers, sign)
	return raw, err
}

// send posts b once. The wait is what a throttled reply asked for before a
// retry; -1 means no retry: the reply was not throttled, or the request
// could not be built or signed, which a retry would not change (B445).
func (c *circuit) send(ctx context.Context, u string, b []byte, headers map[string]string, sign func(*http.Request, []byte) error) ([]byte, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(b))
	if err != nil {
		return nil, -1, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if sign != nil {
		if err := sign(req, b); err != nil {
			return nil, -1, err
		}
	}
	raw, err := do(req)
	var se *statusError
	if errors.As(err, &se) && se.throttled() {
		c.trip(se.backoff)
		return nil, se.backoff, err
	}
	return raw, -1, err
}
