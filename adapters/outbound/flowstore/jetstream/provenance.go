package jetstream

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"strconv"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Defaults of a Provenance store, as in the memory store.
const (
	defaultMaxSessions = 10000
	defaultMaxValues   = 50000
	defaultMaxPlans    = 10000 // the core's (app.PlanRegistry)
)

// labels is the number of provenance labels a session keeps; the first
// agentLabels of them are also kept agent-wide. A replica of an earlier version
// does not read the keys of the labels added since, nor a longer agent record,
// so the agent record keeps its size.
const (
	labels      = 5
	agentLabels = 3
)

// Provenance is a ports.ProvenanceStore on a JetStream key-value bucket.
//
// Keys, under the current HMAC key k:
//
//	l.<mac(k, session, agent, id)>.<label>  the label's value hashes, keyed
//	a.<mac(k, agent, id)>                   the agent-wide label expiries
//	n.<shard>                               live sessions (the session bound)
//
// A record writes its label key (one write per record) and, at most once per
// renewal slack, the session index and the agent key. The session bound is
// spread over index keys of up to 512 sessions, each with its share of
// MaxSessions; every replica must run with the same bound.
type Provenance struct {
	b                *bucketKV
	keys             Keys
	ttl              time.Duration
	maxValues        int
	shards, perShard int
	witness          *witness
	counted          *memo[[8]byte, int64]   // session id: counted until (this replica's view)
	agents           *memo[string, expiries] // agent key: agent-wide label expiries seen
}

var _ ports.ProvenanceStore = (*Provenance)(nil)

func newProvenance(b *bucketKV, keys Keys, ttl time.Duration, maxSessions, maxValues int) *Provenance {
	n, per := shards(maxSessions)
	return &Provenance{
		b: b, keys: keys, ttl: ttl, maxValues: maxValues, shards: n, perShard: per,
		witness: newWitness(labels * maxSessions),
		counted: &memo[[8]byte, int64]{max: maxSessions, expires: func(v int64) int64 { return v }},
		agents: &memo[string, expiries]{max: maxSessions, expires: func(e expiries) int64 {
			return max(e[0], e[1], e[2])
		}},
	}
}

func labelIndex(l domain.ProvenanceLabel) (int, error) {
	switch l {
	case domain.LabelUntrusted:
		return 0, nil
	case domain.LabelExplains:
		return 1, nil
	case domain.LabelDefinition:
		return 2, nil
	case domain.LabelFlagged:
		return 3, nil
	case domain.LabelGuard:
		return 4, nil
	}
	return 0, fmt.Errorf("flow store: unknown provenance label %d", l)
}

func labelKey(sid string, idx int) string { return "l." + sid + "." + strconv.Itoa(idx) }

func agentKey(k []byte, agent string) string { return "a." + keyID(mac(k, "agent", agent)) }

// keyed returns the value hashes keyed under k: the core's hashes are keyed
// again so they mean nothing outside the deployment.
func keyed(k []byte, hs []domain.ValueHash) [][hashLen]byte {
	out := make([][hashLen]byte, len(hs))
	m := hmac.New(sha256.New, k)
	var sum [sha256.Size]byte
	for i, h := range hs {
		m.Reset()
		m.Write([]byte("value"))
		m.Write(h[:])
		copy(out[i][:], m.Sum(sum[:0]))
	}
	return out
}

// Record implements ports.ProvenanceStore.
func (p *Provenance) Record(ctx context.Context, key domain.ProvenanceKey, rec domain.ProvenanceRecord, now time.Time, ttl time.Duration) error {
	idx, err := labelIndex(rec.Label)
	if err != nil {
		return err
	}
	if ttl <= 0 || ttl > p.ttl {
		return fmt.Errorf("flow store: label TTL %s is outside the bucket's %s", ttl, p.ttl)
	}
	ctx, cancel := context.WithTimeout(ctx, p.b.timeout)
	defer cancel()
	k := p.keys.Current
	sess := mac(k, "session", key.Agent, key.Session)
	t, exp := now.UnixNano(), now.Add(ttl).UnixNano()
	if err := p.count(ctx, leaseID(sess), t, exp, ttl); err != nil {
		return err
	}
	lk := labelKey(keyID(sess), idx)
	values := keyed(k, rec.Values)
	var writes uint64
	var snap seen
	var expires int64
	record := func(cur []byte, ok bool) ([]byte, int64, error) {
		s, err := decodeLabelSet(cur, ok)
		if err != nil {
			return nil, 0, err
		}
		if s.expires <= t {
			s = labelSet{writes: s.writes} // an expired label starts empty
		}
		// A record written with this one, or before it, may live longer.
		s.expires = max(s.expires, exp)
		s.add(values, p.maxValues)
		s.writes++
		writes, expires = s.writes, s.expires
		return s.encode(), 0, nil
	}
	err = p.b.submit(ctx, lk, &change{apply: record, now: t,
		before: func() { snap = p.witness.before(lk, t) },
		// A loss is reported by Lookup until the lost state would have
		// expired; the record still goes in.
		read: func(cur []byte, ok bool) {
			if s, err := decodeLabelSet(cur, ok); err == nil {
				p.witness.check(lk, snap, ok, s.writes, s.expires, t)
			}
		},
		stored: func() { p.witness.wrote(lk, writes, expires, t) },
	})
	if err != nil {
		return err
	}
	if idx < agentLabels {
		if err := p.renewAgent(ctx, agentKey(k, key.Agent), idx, t, exp, ttl); err != nil {
			return err
		}
	}
	// Best effort, and last: it has only the time the writes above, which
	// decide, left over.
	if len(rec.Sources) > 0 {
		_ = p.recordSources(ctx, k, keyID(sess), idx, rec.Sources, t, expires)
	}
	return nil
}

// count keeps the session in the session index until at least exp. A new
// session is refused with ports.ErrCapacity when its index key holds its
// share of MaxSessions live sessions; a live session is never evicted.
func (p *Provenance) count(ctx context.Context, id [8]byte, now, exp int64, ttl time.Duration) error {
	known := false
	p.counted.with(now, func(m map[[8]byte]int64, _ bool) { known = m[id] >= exp })
	if known {
		return nil
	}
	held, err := p.b.reserve(ctx, shardKey("n.", id, p.shards), id, exp, exp+int64(slack(ttl)), now, p.perShard, ports.ErrCapacity)
	if err != nil {
		return err
	}
	p.counted.with(now, func(m map[[8]byte]int64, room bool) {
		if _, had := m[id]; had || room {
			m[id] = held
		}
	})
	return nil
}

// renewAgent keeps label idx live agent-wide until at least exp.
func (p *Provenance) renewAgent(ctx context.Context, ak string, idx int, now, exp int64, ttl time.Duration) error {
	known := false
	p.agents.with(now, func(m map[string]expiries, _ bool) { known = m[ak][idx] >= exp })
	if known {
		return nil
	}
	var held expiries
	err := p.b.update(ctx, ak, func(cur []byte, ok bool) ([]byte, error) {
		e, err := decodeExpiries(cur, ok)
		if err != nil {
			return nil, err
		}
		held = e
		if e[idx] >= exp {
			return nil, nil
		}
		held[idx] = exp + int64(slack(ttl))
		return held.encode(), nil
	})
	if err != nil {
		return err
	}
	p.rememberAgent(ak, held, now)
	return nil
}

func (p *Provenance) rememberAgent(ak string, e expiries, now int64) expiries {
	p.agents.with(now, func(m map[string]expiries, room bool) {
		old, had := m[ak]
		e = e.max(old)
		if had || room {
			m[ak] = e
		}
	})
	return e
}

// Lookup implements ports.ProvenanceStore. During a key rotation it reads
// the session under both keys and unions what it finds.
func (p *Provenance) Lookup(ctx context.Context, key domain.ProvenanceKey, hashes []domain.ValueHash, now time.Time) (domain.ProvenanceView, error) {
	ctx, cancel := context.WithTimeout(ctx, p.b.timeout)
	defer cancel()
	v := domain.ProvenanceView{Labels: map[domain.ValueHash]domain.ProvenanceLabel{}}
	for _, k := range p.keys.all() {
		if err := p.lookup(ctx, k, key, hashes, now.UnixNano(), &v); err != nil {
			return domain.ProvenanceView{}, err
		}
	}
	return v, nil
}

func (p *Provenance) lookup(ctx context.Context, k []byte, key domain.ProvenanceKey, hashes []domain.ValueHash, now int64, v *domain.ProvenanceView) error {
	sid := keyID(mac(k, "session", key.Agent, key.Session))
	ak := agentKey(k, key.Agent)
	keys := make([]string, labels, labels+1)
	for i := range keys {
		keys[i] = labelKey(sid, i)
	}
	keys = append(keys, ak)
	var snaps [labels]seen
	var live domain.ProvenanceLabel
	for i := range labels {
		snaps[i] = p.witness.before(keys[i], now)
	}
	res := p.b.getAll(ctx, keys)
	probes := keyed(k, hashes)
	for i := range labels {
		r := res[i]
		if r.err != nil {
			return r.err
		}
		s, err := decodeLabelSet(r.val, r.ok)
		if err != nil {
			return err
		}
		if p.witness.check(keys[i], snaps[i], r.ok, s.writes, s.expires, now) {
			return fmt.Errorf("%w (label %d of agent %s)", ErrStateLost, i, key.Agent)
		}
		if s.expires <= now {
			continue
		}
		bit := domain.ProvenanceLabel(1 << i)
		v.Live |= bit
		live |= bit
		if s.saturated {
			v.Saturated |= bit
		}
		for j, h := range probes {
			if s.has(h) {
				v.Labels[hashes[j]] |= bit
			}
		}
	}
	p.lookupSources(ctx, sid, hashes, probes, now, live, v)
	r := res[labels]
	if r.err != nil {
		return r.err
	}
	e, err := decodeExpiries(r.val, r.ok)
	if err != nil {
		return err
	}
	// What this replica wrote or read counts too: the agent-wide labels
	// never shrink because the store lost a write.
	e = p.rememberAgent(ak, e, now)
	for i, exp := range e {
		if exp > now {
			v.AgentLive |= domain.ProvenanceLabel(1 << i)
		}
	}
	return nil
}
