package guard

import (
	"sync"
	"time"
)

// MinuteLimit enforces a per-route limit over a sliding one-minute window:
// tokens (GatewayPolicy.spec.tokensPerMinute; Allow, then Add once the usage
// is known) or requests (spec.requestsPerMinute; Take). It is per guard
// replica; for a cluster-wide limit use Envoy Gateway global rate limiting
// as well.
type MinuteLimit struct {
	Limits map[string]int // route -> units per minute (0 = unlimited)
	Now    func() time.Time
	mu     sync.Mutex
	usage  map[string][]stamp
}

// stampWidth is how much time one stamp covers: uses this close together
// are counted as one, so a route keeps at most a minute's worth of stamps
// (600) however busy it is.
const stampWidth = 100 * time.Millisecond

type stamp struct {
	from, t time.Time // first and last use counted here
	n       int
}

func (b *MinuteLimit) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

// used returns the units consumed by route in the last minute (caller holds mu).
func (b *MinuteLimit) used(route string) int {
	cutoff := b.now().Add(-time.Minute)
	keep := b.usage[route][:0]
	total := 0
	for _, s := range b.usage[route] {
		if s.t.After(cutoff) {
			keep = append(keep, s)
			total += s.n
		}
	}
	if b.usage == nil {
		b.usage = map[string][]stamp{}
	}
	b.usage[route] = keep
	return total
}

// SetLimits replaces the limits (hot reload).
func (b *MinuteLimit) SetLimits(l map[string]int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.Limits = l
}

// Allow reports whether a new request on route is within budget.
func (b *MinuteLimit) Allow(route string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	limit := b.Limits[route]
	if limit <= 0 {
		return true
	}
	return b.used(route) < limit
}

// Add records consumed units.
func (b *MinuteLimit) Add(route string, n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.add(route, n)
}

// Take records one use of route when that stays within its limit, and
// reports whether it did. The check and the count are one step, so
// concurrent requests cannot pass the limit together. A refused use is not
// counted: a client that keeps retrying is let through again as soon as the
// window has room.
func (b *MinuteLimit) Take(route string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	limit := b.Limits[route]
	if limit <= 0 {
		return true
	}
	if b.used(route) >= limit {
		return false
	}
	b.add(route, 1)
	return true
}

// add records n units (caller holds mu).
func (b *MinuteLimit) add(route string, n int) {
	if n <= 0 || b.Limits[route] <= 0 {
		return
	}
	if b.usage == nil {
		b.usage = map[string][]stamp{}
	}
	now, u := b.now(), b.usage[route]
	if i := len(u) - 1; i >= 0 && now.Sub(u[i].from) < stampWidth {
		u[i].t, u[i].n = now, u[i].n+n
		return
	}
	b.usage[route] = append(u, stamp{from: now, t: now, n: n})
}
