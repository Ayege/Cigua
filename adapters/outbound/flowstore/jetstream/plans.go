package jetstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Plans is a ports.PlanStore on a JetStream key-value bucket.
//
// Keys, under the current HMAC key k:
//
//	p.<mac(k, plan, agent, session)>  the plan (tools, times, approver)
//	r.<mac(k, agent, id)>             the agent's live plans (PlanLimits.PerAgent)
//	q.<shard>                         live plans (PlanLimits.Max)
//
// The store-wide index is spread over keys of up to 512 plans (MaxPlans
// sets how many); each holds its share of PlanLimits.Max.
type Plans struct {
	b       *bucketKV
	keys    Keys
	ttl     time.Duration
	shards  int
	witness *witness
}

var _ ports.PlanStore = (*Plans)(nil)

func newPlans(b *bucketKV, keys Keys, ttl time.Duration, maxPlans int) *Plans {
	n, _ := shards(maxPlans)
	return &Plans{b: b, keys: keys, ttl: ttl, shards: n, witness: newWitness(maxPlans)}
}

// planValue is a stored plan. The agent and session are in the key only.
type planValue struct {
	Tools      []string  `json:"tools"`
	Submitted  time.Time `json:"submitted"`
	ExpiresAt  time.Time `json:"expires_at"`
	ReplacedBy string    `json:"replaced_by,omitempty"`
	Writes     uint64    `json:"writes"`
}

func decodePlan(b []byte, ok bool) (planValue, error) {
	var v planValue
	if !ok {
		return v, nil
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return v, fmt.Errorf("%w: %v", errBadRecord, err)
	}
	return v, nil
}

func (v planValue) plan(agent, session string) domain.Plan {
	return domain.Plan{Agent: agent, Session: session, Tools: v.Tools, Submitted: v.Submitted, ExpiresAt: v.ExpiresAt, ReplacedBy: v.ReplacedBy}
}

func planKey(k []byte, agent, session string) (string, [8]byte) {
	sum := mac(k, "plan", agent, session)
	return "p." + keyID(sum), leaseID(sum)
}

// Create implements ports.PlanStore.
func (s *Plans) Create(ctx context.Context, p domain.Plan, now time.Time, lim ports.PlanLimits) (domain.Plan, error) {
	return s.put(ctx, p, now, lim, false)
}

// Replace implements ports.PlanStore.
func (s *Plans) Replace(ctx context.Context, p domain.Plan, now time.Time, lim ports.PlanLimits) (domain.Plan, error) {
	return s.put(ctx, p, now, lim, true)
}

func (s *Plans) put(ctx context.Context, p domain.Plan, now time.Time, lim ports.PlanLimits, replace bool) (domain.Plan, error) {
	if p.ExpiresAt.Sub(now) > s.ttl {
		return p, fmt.Errorf("flow store: plan lives %s, past the bucket's %s", p.ExpiresAt.Sub(now), s.ttl)
	}
	ctx, cancel := context.WithTimeout(ctx, s.b.timeout)
	defer cancel()
	t := now.UnixNano()
	if !replace && len(s.keys.all()) > 1 {
		// A plan written under the previous key still holds the session.
		if old, ok, err := s.get(ctx, s.keys.Previous, p.Agent, p.Session, t); err != nil {
			return p, err
		} else if ok {
			return old, ports.ErrExists
		}
	}
	k := s.keys.Current
	pk, id := planKey(k, p.Agent, p.Session)
	exp := p.ExpiresAt.UnixNano()
	snap := s.witness.before(pk, t)
	for range maxRetries {
		cur, rev, ok, err := s.b.get(ctx, pk)
		if err != nil {
			return p, err
		}
		old, err := decodePlan(cur, ok)
		if err != nil {
			return p, err
		}
		if s.witness.check(pk, snap, ok, old.Writes, old.ExpiresAt.UnixNano(), t) {
			return p, fmt.Errorf("%w (plan of agent %s)", ErrStateLost, p.Agent)
		}
		live := ok && old.ExpiresAt.After(now)
		switch {
		case live && !replace:
			return old.plan(p.Agent, p.Session), ports.ErrExists
		case live:
			// Same key: the counts do not change, the counted expiry may grow.
			err = s.reserve(ctx, k, p.Agent, id, exp, t, ports.PlanLimits{})
		default:
			err = s.reserve(ctx, k, p.Agent, id, exp, t, lim)
		}
		if err != nil {
			return p, err
		}
		next := planValue{Tools: p.Tools, Submitted: p.Submitted, ExpiresAt: p.ExpiresAt, ReplacedBy: p.ReplacedBy, Writes: old.Writes + 1}
		b, err := json.Marshal(next)
		if err != nil {
			return p, err
		}
		conflict, err := s.b.put(ctx, pk, b, rev, ok)
		if err != nil {
			return p, err
		}
		if !conflict {
			s.witness.wrote(pk, next.Writes, exp, t)
			return p, nil
		}
	}
	return p, fmt.Errorf("flow store: plan of agent %s: %d concurrent writes in a row", p.Agent, maxRetries)
}

// reserve counts the plan in the agent's index and in its shard of the
// store-wide index, within lim (zero limits: never refused). The agent limit
// is checked first; a store-wide refusal releases the agent's entry.
func (s *Plans) reserve(ctx context.Context, k []byte, agent string, id [8]byte, exp, now int64, lim ports.PlanLimits) error {
	ak := "r." + keyID(mac(k, "agent", agent))
	if _, err := s.b.reserve(ctx, ak, id, exp, exp, now, lim.PerAgent, ports.ErrLimit); err != nil {
		return err
	}
	per := 0
	if lim.Max > 0 {
		per = (lim.Max + s.shards - 1) / s.shards
	}
	_, err := s.b.reserve(ctx, shardKey("q.", id, s.shards), id, exp, exp, now, per, ports.ErrCapacity)
	if errors.Is(err, ports.ErrCapacity) {
		if rerr := s.b.release(ctx, ak, id); rerr != nil {
			return errors.Join(err, rerr)
		}
	}
	return err
}

// Get implements ports.PlanStore. During a key rotation it also reads the
// plan written under the previous key.
func (s *Plans) Get(ctx context.Context, agent, session string, now time.Time) (domain.Plan, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, s.b.timeout)
	defer cancel()
	for _, k := range s.keys.all() {
		if p, ok, err := s.get(ctx, k, agent, session, now.UnixNano()); err != nil || ok {
			return p, ok, err
		}
	}
	return domain.Plan{}, false, nil
}

func (s *Plans) get(ctx context.Context, k []byte, agent, session string, now int64) (domain.Plan, bool, error) {
	pk, _ := planKey(k, agent, session)
	snap := s.witness.before(pk, now)
	cur, _, ok, err := s.b.get(ctx, pk)
	if err != nil {
		return domain.Plan{}, false, err
	}
	v, err := decodePlan(cur, ok)
	if err != nil {
		return domain.Plan{}, false, err
	}
	if s.witness.check(pk, snap, ok, v.Writes, v.ExpiresAt.UnixNano(), now) {
		return domain.Plan{}, false, fmt.Errorf("%w (plan of agent %s)", ErrStateLost, agent)
	}
	if !ok || v.ExpiresAt.UnixNano() <= now {
		return domain.Plan{}, false, nil
	}
	return v.plan(agent, session), true, nil
}
