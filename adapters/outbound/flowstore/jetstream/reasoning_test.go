package jetstream

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ayege/cigua/adapters/outbound/flowstore/flowstoretest"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// reasoningTTL is the reasoning item TTL of reasoningReplica.
const reasoningTTL = 24 * time.Hour

// reasoningReplica attaches one guard replica's reasoning item store to
// bucket, with the default per-key bound.
func reasoningReplica(t *testing.T, bucket string, keys Keys, maxItems int) *ReasoningItems {
	t.Helper()
	return attach(t, Config{Bucket: bucket, Keys: keys, ReasoningTTL: reasoningTTL, MaxReasoningItems: maxItems}).Reasoning
}

func TestReasoningItemsContract(t *testing.T) {
	flowstoretest.ReasoningItems(t, func() ports.ReasoningItemStore {
		return reasoningReplica(t, freshBucket(), Keys{Current: key1}, 4)
	})
}

var conv = domain.ReasoningKey{Agent: "spiffe://x/a", Session: "s1", Model: "gpt-5"}

func hashes(from, to int) []domain.ValueHash {
	var out []domain.ValueHash
	for i := from; i < to; i++ {
		out = append(out, vh(i))
	}
	return out
}

func allKnown(t *testing.T, s *ReasoningItems, key domain.ReasoningKey, at time.Time, hs []domain.ValueHash) bool {
	t.Helper()
	got, err := s.Known(context.Background(), key, hs, at)
	if err != nil {
		t.Fatal(err)
	}
	return !slices.Contains(got, false)
}

// B227: replicas share reasoning items. Records through two replicas at
// once union, every replica knows them, and so does a replica attached
// later (a restart): the key is the deployment's, not drawn per process.
func TestReasoningItemsShared(t *testing.T) {
	ctx := context.Background()
	bucket := freshBucket()
	a := reasoningReplica(t, bucket, Keys{Current: key1}, 0)
	b := reasoningReplica(t, bucket, Keys{Current: key1}, 0)
	const writers, each = 8, 5
	var wg sync.WaitGroup
	for w := range writers {
		store := []*ReasoningItems{a, b}[w%2]
		wg.Go(func() {
			if err := store.Record(ctx, conv, hashes(w*each, (w+1)*each), t0, time.Hour, ports.ReasoningItemLimits{}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	all := hashes(0, writers*each)
	restarted := reasoningReplica(t, bucket, Keys{Current: key1}, 0)
	for name, s := range map[string]*ReasoningItems{"a": a, "b": b, "restarted": restarted} {
		if !allKnown(t, s, conv, t0.Add(time.Minute), all) {
			t.Fatalf("replica %s does not know every item", name)
		}
	}
	if allKnown(t, b, domain.ReasoningKey{Agent: conv.Agent, Session: conv.Session, Model: "gpt-5-nano"}, t0, all[:1]) {
		t.Fatal("an item is known under another model")
	}
}

// The store-wide bound holds across replicas: what one replica recorded
// counts against another, and expired hashes make room on both.
func TestReasoningBoundAcrossReplicas(t *testing.T) {
	ctx := context.Background()
	bucket := freshBucket()
	a := reasoningReplica(t, bucket, Keys{Current: key1}, 10)
	b := reasoningReplica(t, bucket, Keys{Current: key1}, 10)
	lim := ports.ReasoningItemLimits{Max: 10, PerKey: 8}
	if err := a.Record(ctx, conv, hashes(0, 8), t0, time.Hour, lim); err != nil {
		t.Fatal(err)
	}
	other := domain.ReasoningKey{Agent: "spiffe://x/b", Session: "s1", Model: "gpt-5"}
	at := t0.Add(10 * time.Minute)
	if err := b.Record(ctx, other, hashes(100, 104), at, time.Hour, lim); !errors.Is(err, ports.ErrCapacity) {
		t.Fatalf("want ErrCapacity past the store-wide bound on the other replica, got %v", err)
	}
	if !allKnown(t, b, other, at, hashes(100, 102)) || allKnown(t, b, other, at, hashes(102, 103)) {
		t.Fatal("the hashes before the one that did not fit are kept, the rest are not")
	}
	// The first replica's hashes expire at t0+1h and make room.
	later := t0.Add(61 * time.Minute)
	if err := b.Record(ctx, other, hashes(102, 108), later, time.Hour, lim); err != nil {
		t.Fatalf("expired hashes did not make room: %v", err)
	}
}

// B534: the per-agent bound holds across replicas and across racing
// writers: sixteen conversations of one agent, recorded through two
// replicas at once, fit exactly the agent's bound, while another agent's
// conversation still records.
func TestReasoningAgentBoundRaces(t *testing.T) {
	ctx := context.Background()
	bucket := freshBucket()
	replicas := []*ReasoningItems{
		reasoningReplica(t, bucket, Keys{Current: key1}, 0),
		reasoningReplica(t, bucket, Keys{Current: key1}, 0),
	}
	const writers, bound = 16, 5
	lim := ports.ReasoningItemLimits{PerAgent: bound}
	var wg sync.WaitGroup
	var mu sync.Mutex
	recorded := 0
	for w := range writers {
		key := domain.ReasoningKey{Agent: conv.Agent, Session: "s" + string(rune('a'+w)), Model: conv.Model}
		wg.Go(func() {
			err := replicas[w%2].Record(ctx, key, hashes(w, w+1), t0, time.Hour, lim)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				recorded++
			case !errors.Is(err, ports.ErrLimit):
				t.Errorf("writer %d: %v", w, err)
			}
		})
	}
	wg.Wait()
	if recorded != bound {
		t.Fatalf("%d conversations of one agent recorded, want exactly %d", recorded, bound)
	}
	other := domain.ReasoningKey{Agent: "spiffe://x/b", Session: "s1", Model: conv.Model}
	if err := replicas[0].Record(ctx, other, hashes(100, 101), t0, time.Hour, lim); err != nil {
		t.Fatalf("another agent is held by the first one's bound: %v", err)
	}
	// What the agent holds expires at t0+1h and makes room (plus the
	// renewal slack the counted index keeps).
	later := t0.Add(time.Hour + 2*slack(time.Hour))
	if err := replicas[1].Record(ctx, conv, hashes(200, 201), later, time.Hour, lim); err != nil {
		t.Fatalf("expired hashes did not make room for the agent: %v", err)
	}
}

// The agent index holds one entry per conversation, so its record must fit
// the server's message size: a bound past that is held to it.
func TestReasoningAgentBoundFitsTheMessage(t *testing.T) {
	s := attach(t, Config{Bucket: freshBucket(), Keys: Keys{Current: key1}, ReasoningTTL: reasoningTTL}).Reasoning
	if s.agentEntries <= 0 || s.agentEntries*tallyLen+1+tagLen > 1<<20 {
		t.Fatalf("the agent index holds up to %d entries: past the default 1 MiB message", s.agentEntries)
	}
	if got := s.agentBound(ports.ReasoningItemLimits{PerAgent: 10 * s.agentEntries}); got != s.agentEntries {
		t.Fatalf("a bound past the message is held to %d, got %d", s.agentEntries, got)
	}
	if got := s.agentBound(ports.ReasoningItemLimits{PerAgent: 7}); got != 7 {
		t.Fatalf("a bound within the message stays: got %d", got)
	}
	if got := s.agentBound(ports.ReasoningItemLimits{}); got != 0 {
		t.Fatalf("no bound stays none: got %d", got)
	}
}

// The counted index counts the items a key holds, not its bound: ten
// conversations of one item each fit a store of ten.
func TestReasoningIndexCountsHeldItems(t *testing.T) {
	ctx := context.Background()
	s := reasoningReplica(t, freshBucket(), Keys{Current: key1}, 10)
	lim := ports.ReasoningItemLimits{Max: 10, PerKey: 4096}
	for i := range 10 {
		key := domain.ReasoningKey{Agent: conv.Agent, Session: conv.Session, Model: string(rune('a' + i))}
		if err := s.Record(ctx, key, hashes(i, i+1), t0, time.Hour, lim); err != nil {
			t.Fatalf("conversation %d: %v", i, err)
		}
	}
	if err := s.Record(ctx, conv, hashes(10, 11), t0, time.Hour, lim); !errors.Is(err, ports.ErrCapacity) {
		t.Fatalf("the eleventh item: want ErrCapacity, got %v", err)
	}
}

// The counted index leaves every shard at least the per-key bound, so one
// conversation reaches its own bound whatever shard it lands in. Leases of
// 512 entries per shard would have held it at 512.
func TestReasoningKeyReachesItsBound(t *testing.T) {
	ctx := context.Background()
	s := attach(t, Config{Bucket: freshBucket(), Keys: Keys{Current: key1}, ReasoningTTL: reasoningTTL,
		MaxReasoningItems: 4096, MaxReasoningPerKey: 1024}).Reasoning
	if s.shards != 4 {
		t.Fatalf("%d shards, want 4", s.shards)
	}
	lim := ports.ReasoningItemLimits{Max: 4096, PerKey: 1024}
	if err := s.Record(ctx, conv, hashes(0, 1024), t0, time.Hour, lim); err != nil {
		t.Fatalf("one key up to its bound: %v", err)
	}
	if err := s.Record(ctx, conv, hashes(1024, 1025), t0, time.Hour, lim); !errors.Is(err, ports.ErrLimit) {
		t.Fatalf("past its bound: want ErrLimit, got %v", err)
	}
	// The default bounds: 48 shards, each holding more than a key's bound.
	d := newReasoningItems(nil, Keys{}, time.Hour, 200000, 4096, 1<<20, 1<<15)
	if share := (200000 + d.shards - 1) / d.shards; d.shards != 48 || share < 4096 {
		t.Fatalf("default bounds: %d shards of %d", d.shards, share)
	}
}

// During a key rotation, items recorded under the previous key are still
// known; their next use records them under the current key.
func TestReasoningKeyRotation(t *testing.T) {
	ctx := context.Background()
	bucket := freshBucket()
	before := reasoningReplica(t, bucket, Keys{Current: key1}, 0)
	during := reasoningReplica(t, bucket, Keys{Current: key2, Previous: key1}, 0)
	after := reasoningReplica(t, bucket, Keys{Current: key2}, 0)
	items := hashes(0, 2)
	if err := before.Record(ctx, conv, items, t0, time.Hour, ports.ReasoningItemLimits{}); err != nil {
		t.Fatal(err)
	}
	at := t0.Add(time.Minute)
	if !allKnown(t, during, conv, at, items) {
		t.Fatal("items under the previous key must be known during the grace window")
	}
	if allKnown(t, after, conv, at, items[:1]) {
		t.Fatal("after the grace window only the current key counts")
	}
	if err := during.Record(ctx, conv, items, at, time.Hour, ports.ReasoningItemLimits{}); err != nil {
		t.Fatal(err)
	}
	if !allKnown(t, after, conv, at, items) {
		t.Fatal("their use must move the items to the current key")
	}
}

// itemSet.add renews held hashes in place, adds new ones up to cut in
// order (a repeated new hash counts once), stops at the first that does
// not fit, and reports whether the set changed.
func TestItemSetAdd(t *testing.T) {
	hk := func(b byte) [hashLen]byte { return [hashLen]byte{b} }
	held := func() itemSet {
		// len == cap, so an added hash moves the items to a new array.
		return itemSet{items: slices.Clip([]item{{hash: hk(2), expires: 10}, {hash: hk(4), expires: 10}})}
	}
	for _, c := range []struct {
		name             string
		hs               [][hashLen]byte
		exp              int64
		cut              int
		want             []item
		changed, stopped bool
	}{
		{"a renewal", [][hashLen]byte{hk(4)}, 20, 0,
			[]item{{hk(2), 10}, {hk(4), 20}}, true, false},
		{"a renewal to an earlier expiry", [][hashLen]byte{hk(4)}, 5, 0,
			[]item{{hk(2), 10}, {hk(4), 10}}, false, false},
		{"a new hash, then a renewal", [][hashLen]byte{hk(3), hk(4)}, 20, 1,
			[]item{{hk(2), 10}, {hk(3), 20}, {hk(4), 20}}, true, false},
		{"a repeated new hash counts once", [][hashLen]byte{hk(1), hk(1), hk(5)}, 20, 2,
			[]item{{hk(1), 20}, {hk(2), 10}, {hk(4), 10}, {hk(5), 20}}, true, false},
		{"past cut, nothing after the hash that does not fit", [][hashLen]byte{hk(1), hk(5), hk(2)}, 20, 1,
			[]item{{hk(1), 20}, {hk(2), 10}, {hk(4), 10}}, true, true},
		{"no room for the first hash", [][hashLen]byte{hk(1), hk(2)}, 20, 0,
			[]item{{hk(2), 10}, {hk(4), 10}}, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := held()
			changed, stopped := s.add(c.hs, c.exp, c.cut)
			if !slices.Equal(s.items, c.want) || changed != c.changed || stopped != c.stopped {
				t.Fatalf("add = %v, changed %v, stopped %v; want %v, %v, %v", s.items, changed, stopped, c.want, c.changed, c.stopped)
			}
		})
	}
}
