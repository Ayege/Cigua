package guard

import (
	"sync"
	"time"
)

// TokenBudget enforces tokens-per-minute per route over a sliding one-minute
// window (GatewayPolicy.spec.tokensPerMinute). It is per guard replica; for a
// cluster-wide budget use Envoy Gateway global rate limiting as well.
type TokenBudget struct {
	Limits map[string]int // route -> tokens per minute (0 = unlimited)
	Now    func() time.Time
	mu     sync.Mutex
	usage  map[string][]stamp
}

type stamp struct {
	t time.Time
	n int
}

func (b *TokenBudget) now() time.Time {
	if b.Now != nil {
		return b.Now()
	}
	return time.Now()
}

// used returns tokens consumed by route in the last minute (caller holds mu).
func (b *TokenBudget) used(route string) int {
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

// Allow reports whether a new request on route is within budget.
func (b *TokenBudget) Allow(route string) bool {
	limit := b.Limits[route]
	if limit <= 0 {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used(route) < limit
}

// Add records consumed tokens.
func (b *TokenBudget) Add(route string, n int) {
	if n <= 0 || b.Limits[route] <= 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.usage == nil {
		b.usage = map[string][]stamp{}
	}
	b.usage[route] = append(b.usage[route], stamp{t: b.now(), n: n})
}
