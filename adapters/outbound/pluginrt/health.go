package pluginrt

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/ayege/cigua/core/ports"
)

// Plugin health (ADR-0019): a plugin that fails DegradeAfter calls of one
// cause since its last success is degraded. While degraded it is not called
// at all (no latency spent on a broken plugin); calls fail at once, so the
// route's failure mode applies, and the coverage report shows the gap. After
// ProbeEvery one call is let through as a probe; a success restores the
// plugin.
//
// Failures are counted per cause (B181): a plugin is broken in one way
// (down, hung, replying garbage), and a caller who can make some calls fail
// must not add them to another cause. Failures the input picks are not
// counted at all, because degrading the plugin would fail every other
// caller's content too: a timeout on content past the plugin's size budget
// (padding), and a plugin that refuses the input (InvalidArgument,
// ResourceExhausted, OutOfRange), which answers at once and so costs no
// latency to keep calling. Nor is a timeout at a deadline of the caller's
// that ended before the detector's own (B85): a request deadline, or a
// bench timeout shorter than the plugin's latency.
type health struct {
	DegradeAfter int           // default 5
	ProbeEvery   time.Duration // default 30s
	now          func() time.Time

	mu    sync.Mutex
	state map[string]*pluginHealth
}

// healthState is a plugin's state: healthy (called normally) or degraded
// (not called, except one probe per ProbeEvery). healthy -> degraded after
// DegradeAfter failures of one counted cause since the last success;
// degraded -> healthy on any success.
type healthState uint8

const (
	stateHealthy healthState = iota
	stateDegraded
)

// failureCause classifies a call result for health (causeOf).
type failureCause uint8

const (
	causeNone        failureCause = iota // success
	causeTimeout                         // deadline on content within the size budget
	causeUnavailable                     // the plugin cannot be reached
	causeReply                           // the reply failed validation (ADR-0046)
	causeError                           // any other error
	causeInput                           // the input picked it: never counted
	causeCaller                          // a deadline of the caller's: never counted
	numCauses
)

func (c failureCause) String() string {
	return [...]string{"none", "timeout", "unavailable", "reply", "error", "input", "caller"}[c]
}

// causeOf classifies a call's error. oversized says the content was past
// the plugin's size budget.
func causeOf(err error, oversized bool) failureCause {
	if err == nil {
		return causeNone
	}
	code := status.Code(err)
	if errors.Is(err, context.DeadlineExceeded) {
		code = codes.DeadlineExceeded
	}
	switch code {
	case codes.DeadlineExceeded:
		if oversized {
			return causeInput
		}
		return causeTimeout
	case codes.Unavailable:
		return causeUnavailable
	case codes.InvalidArgument, codes.ResourceExhausted, codes.OutOfRange:
		return causeInput
	case codes.Unknown:
		if _, ok := status.FromError(err); !ok {
			return causeReply // not a gRPC status: validate refused the reply
		}
	}
	return causeError
}

type pluginHealth struct {
	state     healthState
	fails     [numCauses]int // failures of each cause since the last success
	lastProbe time.Time      // degraded: when the last probe was let through
}

// ErrDegraded is returned for calls to a degraded plugin.
var ErrDegraded = errors.New("plugin is degraded after repeated failures")

func (h *health) clock() time.Time {
	if h.now != nil {
		return h.now()
	}
	return time.Now()
}

// allow reports whether a call may go to the plugin.
func (h *health) allow(name string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.state[name]
	if p == nil || p.state == stateHealthy {
		return true
	}
	every := h.ProbeEvery
	if every <= 0 {
		every = 30 * time.Second
	}
	if now := h.clock(); now.Sub(p.lastProbe) >= every {
		p.lastProbe = now
		return true
	}
	return false
}

// callerDeadline reports whether ctx ended at a deadline of the caller's
// rather than at the detector's own (ports.ErrDetectorDeadline). A context
// past its deadline ends at once, so it is waited for; one that has not
// ended means the plugin gave up by itself, which is its doing.
func callerDeadline(ctx context.Context) bool {
	if dl, ok := ctx.Deadline(); ok && ctx.Err() == nil && !time.Now().Before(dl) {
		<-ctx.Done()
	}
	return ctx.Err() != nil && !errors.Is(context.Cause(ctx), ports.ErrDetectorDeadline)
}

// record notes a call result by its cause (causeOf).
func (h *health) record(name string, cause failureCause) {
	if cause == causeInput || cause == causeCaller {
		return // neither counts nor resets
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.state == nil {
		h.state = map[string]*pluginHealth{}
	}
	p := h.state[name]
	if p == nil {
		p = &pluginHealth{}
		h.state[name] = p
	}
	if cause == causeNone {
		p.state, p.fails = stateHealthy, [numCauses]int{}
		return
	}
	p.fails[cause]++
	after := h.DegradeAfter
	if after <= 0 {
		after = 5
	}
	if p.state == stateHealthy && p.fails[cause] >= after {
		p.state, p.lastProbe = stateDegraded, h.clock()
	}
}

// degraded lists degraded plugins.
func (h *health) degraded() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for n, p := range h.state {
		if p.state == stateDegraded {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}
