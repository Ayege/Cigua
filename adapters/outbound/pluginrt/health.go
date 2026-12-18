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
// bench timeout shorter than the plugin's latency. Calls that are not live
// traffic (bench, red-team campaigns) are outside health altogether
// (ports.WithoutHealth, B345): they are not counted, do not reset the
// counts and are not held back for a degraded plugin.
//
// Timeouts degrade a plugin only when it is hung, not when it is slow
// (B226). Load slows a plugin past the detector deadline on small inputs
// too, any caller can add load, and a degraded plugin is skipped for every
// caller until a probe: on a fail-open route a load spike would switch
// detection off for everyone, for up to ProbeEvery after the load ends. So
// the DegradeAfter-th timeout starts a liveness check instead (checkAlive):
// the plugin gets a few bytes and AliveWithin to answer. An answer means it
// is slow, and its timeouts start counting again from zero; no answer
// degrades it. Each timed-out call still fails, so the route's failure
// mode applies to it.
type health struct {
	DegradeAfter int              // default 5
	ProbeEvery   time.Duration    // default 30s
	AliveWithin  time.Duration    // default 10s
	now          func() time.Time // nil: time.Now; read and set under mu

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
	checking  bool           // a liveness check is running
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
	if now := h.clock(); now.Sub(p.lastProbe) >= h.probeEvery() {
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

func (h *health) degradeAfter() int {
	if h.DegradeAfter <= 0 {
		return 5
	}
	return h.DegradeAfter
}

func (h *health) probeEvery() time.Duration {
	if h.ProbeEvery <= 0 {
		return 30 * time.Second
	}
	return h.ProbeEvery
}

func (h *health) aliveWithin() time.Duration {
	if h.AliveWithin <= 0 {
		return 10 * time.Second
	}
	return h.AliveWithin
}

// record notes a call result by its cause (causeOf). It reports whether a
// liveness check should start: on the DegradeAfter-th timeout of a healthy
// plugin, when none is running. The check's result goes to alive.
func (h *health) record(name string, cause failureCause) (check bool) {
	if cause == causeInput || cause == causeCaller {
		return false // neither counts nor resets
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
		return false
	}
	p.fails[cause]++
	switch {
	case p.state != stateHealthy || p.fails[cause] < h.degradeAfter():
	case cause != causeTimeout:
		p.state, p.lastProbe = stateDegraded, h.clock()
	case !p.checking:
		p.checking = true
		return true
	}
	return false
}

// alive ends a liveness check. An answer resets the timeout count; no
// answer degrades the plugin, unless a success has reset the count since.
func (h *health) alive(name string, answered bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.state[name]
	if p == nil {
		return
	}
	p.checking = false
	switch {
	case answered:
		p.fails[causeTimeout] = 0
	case p.state == stateHealthy && p.fails[causeTimeout] >= h.degradeAfter():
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
