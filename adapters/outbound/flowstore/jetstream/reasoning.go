package jetstream

import (
	"context"
	"fmt"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// ReasoningItems is a ports.ReasoningItemStore on a JetStream key-value
// bucket (ADR-0049), so every replica, and a restarted one, knows the
// encrypted reasoning items a reply carried through any replica.
//
// Keys, under the current HMAC key k:
//
//	i.<mac(k, reasoning, agent, session, model)>  the key's item hashes, keyed, each with its expiry
//	c.<shard>                                     live hashes per key (ReasoningItemLimits.Max)
//	g.<mac(k, reasoning-agent, agent)>            live hashes per key of one agent (ReasoningItemLimits.PerAgent)
//
// The per-key bound is checked in the key's own record. The store-wide
// bound is a counted index: a shard entry counts a whole (agent, session,
// model), how many live hashes it holds and until when, instead of one
// lease per hash. An entry never shrinks while it is live, so a key keeps
// its largest count until its last hash expires; that over-counts, it never
// under-counts. The index has as many shards as leave each one at least
// MaxReasoningPerKey of the bound, so one conversation can reach its own
// bound in any shard.
//
// The per-agent bound is the same counted index in one key per agent:
// an entry per (agent, session, model) with its count of hashes, summed over
// the agent's entries. Racing replicas update it by compare-and-swap, so
// none passes the bound. The index renews its entries once per renewal
// slack, so an agent's busy conversations do not each rewrite it, and it
// over-counts, for up to the slack, what has expired. Its record holds
// one entry per key, so a bound past what fits the server's message size is
// held to it (agentBound).
type ReasoningItems struct {
	b            *bucketKV
	keys         Keys
	ttl          time.Duration
	shards       int
	perRecord    int // the hashes one record holds within the server's message size
	agentEntries int // the keys one agent's index record holds within the server's message size
	witness      *witness
}

var _ ports.ReasoningItemStore = (*ReasoningItems)(nil)

func newReasoningItems(b *bucketKV, keys Keys, ttl time.Duration, maxItems, maxPerKey, maxPerRecord, maxAgentEntries int) *ReasoningItems {
	return &ReasoningItems{b: b, keys: keys, ttl: ttl, shards: max(1, maxItems/max(maxPerKey, shardSize)),
		perRecord: maxPerRecord, agentEntries: maxAgentEntries, witness: newWitness(maxItems)}
}

// agentBound is the per-agent bound of lim, held to what the agent's index
// record can count (0: none).
func (s *ReasoningItems) agentBound(lim ports.ReasoningItemLimits) int {
	if lim.PerAgent <= 0 {
		return 0
	}
	return min(lim.PerAgent, s.agentEntries)
}

func itemKey(k []byte, key domain.ReasoningKey) (string, [8]byte) {
	sum := mac(k, "reasoning", key.Agent, key.Session, key.Model)
	return "i." + keyID(sum), leaseID(sum)
}

func agentIndexKey(k []byte, agent string) string {
	return "g." + keyID(mac(k, "reasoning-agent", agent))
}

func reasoningWhat(key domain.ReasoningKey) string { return "reasoning items of agent " + key.Agent }

// Record implements ports.ReasoningItemStore. During a key rotation a hash
// known only under the previous key is new under the current one, so its
// next use moves it there.
func (s *ReasoningItems) Record(ctx context.Context, key domain.ReasoningKey, hashes []domain.ValueHash, now time.Time, ttl time.Duration, lim ports.ReasoningItemLimits) error {
	if ttl <= 0 || ttl > s.ttl {
		return fmt.Errorf("flow store: reasoning item TTL %s is outside the bucket's %s", ttl, s.ttl)
	}
	if len(hashes) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, s.b.timeout)
	defer cancel()
	k := s.keys.Current
	ik, id := itemKey(k, key)
	t, exp := now.UnixNano(), now.Add(ttl).UnixNano()
	hs := keyed(k, hashes)
	perKey := s.perRecord
	if lim.PerKey > 0 {
		perKey = min(perKey, lim.PerKey)
	}
	perAgent := s.agentBound(lim)
	share := 0
	if lim.Max > 0 {
		share = (lim.Max + s.shards - 1) / s.shards
	}
	unlock, err := s.b.lock(ctx, ik)
	if err != nil {
		return err
	}
	defer unlock()
	snap := s.witness.before(ik, t)
	for attempt := range maxRetries {
		cur, rev, ok, err := s.b.get(ctx, ik)
		if err != nil {
			return err
		}
		set, err := decodeItemSet(cur, ok)
		if err != nil {
			return err
		}
		// A loss is reported by Known until the lost state would have
		// expired; the record still goes in.
		s.witness.check(ik, snap, ok, set.writes, set.expires(), t)
		set.sweep(t)
		base, fresh := len(set.items), set.fresh(hs)
		// The per-key bound cuts first; the store-wide bound may cut more.
		cut, full := min(fresh, max(perKey-base, 0)), ports.ErrLimit
		if _, live := set.expiry(hs[0]); cut == 0 && !live {
			return full // the first hash is new and does not fit: nothing to write
		}
		until := max(set.expires(), exp)
		if perAgent > 0 {
			granted, err := s.b.tally(ctx, agentIndexKey(k, key.Agent), id, base, base+cut, until, t, perAgent, slack(ttl))
			if err != nil {
				return err
			}
			cut = min(cut, granted-base) // full stays ErrLimit
		}
		granted, err := s.b.tally(ctx, shardKey("c.", id, s.shards), id, base, base+cut, until, t, share, 0)
		if err != nil {
			return err
		}
		if granted-base < cut {
			cut, full = granted-base, ports.ErrCapacity
		}
		changed, stopped := set.add(hs, exp, cut)
		var result error
		if stopped {
			result = full
		}
		if !changed {
			return result
		}
		set.writes++
		conflict, err := s.b.put(ctx, ik, set.encode(), rev, ok)
		if err != nil {
			return err
		}
		if !conflict {
			s.witness.wrote(ik, set.writes, set.expires(), t)
			return result
		}
		if err := backoff(ctx, attempt); err != nil {
			return err
		}
	}
	return fmt.Errorf("flow store: %s: %d concurrent writes in a row", reasoningWhat(key), maxRetries)
}

// Known implements ports.ReasoningItemStore. During a key rotation it reads
// the key under both keys and unions what it finds.
func (s *ReasoningItems) Known(ctx context.Context, key domain.ReasoningKey, hashes []domain.ValueHash, now time.Time) ([]bool, error) {
	ctx, cancel := context.WithTimeout(ctx, s.b.timeout)
	defer cancel()
	t := now.UnixNano()
	out := make([]bool, len(hashes))
	for _, k := range s.keys.all() {
		ik, _ := itemKey(k, key)
		snap := s.witness.before(ik, t)
		cur, _, ok, err := s.b.get(ctx, ik)
		if err != nil {
			return nil, err
		}
		set, err := decodeItemSet(cur, ok)
		if err != nil {
			return nil, err
		}
		if s.witness.check(ik, snap, ok, set.writes, set.expires(), t) {
			return nil, fmt.Errorf("%w (%s)", ErrStateLost, reasoningWhat(key))
		}
		for i, h := range keyed(k, hashes) {
			if e, ok := set.expiry(h); ok && e > t {
				out[i] = true
			}
		}
	}
	return out, nil
}
