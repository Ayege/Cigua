package pluginrt

import (
	"errors"
	"sort"
	"sync"
	"time"
)

// Plugin health (ADR-0019): a plugin that fails DegradeAfter calls in a row
// is degraded. While degraded it is not called at all (no latency spent on a
// broken plugin); calls fail at once, so the route's failure mode applies,
// and the coverage report shows the gap. After ProbeEvery one call is let
// through as a probe; a success restores the plugin.
type health struct {
	DegradeAfter int           // default 5
	ProbeEvery   time.Duration // default 30s
	now          func() time.Time

	mu    sync.Mutex
	state map[string]*pluginHealth
}

// healthState is a plugin's state: healthy (called normally) or degraded
// (not called, except one probe per ProbeEvery). healthy -> degraded after
// DegradeAfter failures in a row; degraded -> healthy on any success.
type healthState uint8

const (
	stateHealthy healthState = iota
	stateDegraded
)

type pluginHealth struct {
	state     healthState
	fails     int       // failures in a row
	lastProbe time.Time // degraded: when the last probe was let through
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

// record notes a call result.
func (h *health) record(name string, err error) {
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
	if err == nil {
		p.state, p.fails = stateHealthy, 0
		return
	}
	p.fails++
	after := h.DegradeAfter
	if after <= 0 {
		after = 5
	}
	if p.state == stateHealthy && p.fails >= after {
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
