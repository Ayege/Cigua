package jetstream

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/ayege/cigua/core/ports"
)

// Encodings are big endian, versioned by their first byte. Times are Unix
// nanoseconds.
const (
	recordVersion = 1
	hashLen       = 16
	labelHeader   = 1 + 8 + 8 + 1 + 4 // version, expires, writes, flags, count
)

var errBadRecord = errors.New("flow store: malformed record")

// labelSet is one (session, label) key: the keyed value hashes, sorted, and
// when the label expires.
type labelSet struct {
	expires   int64
	writes    uint64
	saturated bool
	values    [][hashLen]byte
}

func decodeLabelSet(b []byte, ok bool) (labelSet, error) {
	if !ok {
		return labelSet{}, nil
	}
	if len(b) < labelHeader || b[0] != recordVersion {
		return labelSet{}, errBadRecord
	}
	s := labelSet{
		expires:   int64(binary.BigEndian.Uint64(b[1:])), // #nosec G115 -- a time written by encode
		writes:    binary.BigEndian.Uint64(b[9:]),
		saturated: b[17]&1 != 0,
	}
	n := int(binary.BigEndian.Uint32(b[18:]))
	if len(b) != labelHeader+n*hashLen {
		return labelSet{}, errBadRecord
	}
	s.values = make([][hashLen]byte, n)
	for i := range s.values {
		copy(s.values[i][:], b[labelHeader+i*hashLen:])
	}
	return s, nil
}

func (s labelSet) encode() []byte {
	b := make([]byte, labelHeader, labelHeader+len(s.values)*hashLen)
	b[0] = recordVersion
	binary.BigEndian.PutUint64(b[1:], uint64(s.expires)) // #nosec G115 -- Unix nanoseconds
	binary.BigEndian.PutUint64(b[9:], s.writes)
	if s.saturated {
		b[17] = 1
	}
	binary.BigEndian.PutUint32(b[18:], uint32(len(s.values))) // #nosec G115 -- bounded by MaxValues
	for _, v := range s.values {
		b = append(b, v[:]...)
	}
	return b
}

func cmpHash(a, b [hashLen]byte) int { return bytes.Compare(a[:], b[:]) }

func (s labelSet) has(h [hashLen]byte) bool {
	_, ok := slices.BinarySearchFunc(s.values, h, cmpHash)
	return ok
}

// add adds vs in order up to max values; the first that does not fit marks
// the set saturated and nothing after it is added (as in the memory store).
func (s *labelSet) add(vs [][hashLen]byte, max int) {
	var added [][hashLen]byte
	for _, v := range vs {
		if s.has(v) || slices.Contains(added, v) {
			continue
		}
		if len(s.values)+len(added) >= max {
			s.saturated = true
			break
		}
		added = append(added, v)
	}
	if len(added) == 0 {
		return
	}
	slices.SortFunc(added, cmpHash)
	merged := make([][hashLen]byte, 0, len(s.values)+len(added))
	i, j := 0, 0
	for i < len(s.values) && j < len(added) {
		if cmpHash(s.values[i], added[j]) < 0 {
			merged = append(merged, s.values[i])
			i++
		} else {
			merged = append(merged, added[j])
			j++
		}
	}
	merged = append(merged, s.values[i:]...)
	s.values = append(merged, added[j:]...)
}

// expiries are per-label expiries: the agent-wide labels (AgentLive).
type expiries [labels]int64

func decodeExpiries(b []byte, ok bool) (expiries, error) {
	var e expiries
	if !ok {
		return e, nil
	}
	if len(b) != 1+8*labels || b[0] != recordVersion {
		return e, errBadRecord
	}
	for i := range e {
		e[i] = int64(binary.BigEndian.Uint64(b[1+8*i:])) // #nosec G115 -- a time written by encode
	}
	return e, nil
}

func (e expiries) encode() []byte {
	b := make([]byte, 1+8*labels)
	b[0] = recordVersion
	for i, v := range e {
		binary.BigEndian.PutUint64(b[1+8*i:], uint64(v)) // #nosec G115 -- Unix nanoseconds
	}
	return b
}

func (e expiries) max(o expiries) expiries {
	for i := range e {
		e[i] = max(e[i], o[i])
	}
	return e
}

// leases is an index: entry id to expiry. It bounds live entries across
// replicas (sessions, plans) without listing keys.
type leases map[[8]byte]int64

func decodeLeases(b []byte, ok bool) (leases, error) {
	l := leases{}
	if !ok {
		return l, nil
	}
	if len(b) < 1 || b[0] != recordVersion || (len(b)-1)%16 != 0 {
		return nil, errBadRecord
	}
	for p := 1; p < len(b); p += 16 {
		var id [8]byte
		copy(id[:], b[p:])
		l[id] = int64(binary.BigEndian.Uint64(b[p+8:])) // #nosec G115 -- a time written by encode
	}
	return l, nil
}

func (l leases) encode() []byte {
	ids := make([][8]byte, 0, len(l))
	for id := range l {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b [8]byte) int { return bytes.Compare(a[:], b[:]) })
	b := make([]byte, 1, 1+16*len(l))
	b[0] = recordVersion
	for _, id := range ids {
		b = append(b, id[:]...)
		b = binary.BigEndian.AppendUint64(b, uint64(l[id])) // #nosec G115 -- Unix nanoseconds
	}
	return b
}

// shardSize is the number of ids one index key holds at most; a larger bound
// is spread over several keys, each with its share of the bound.
const shardSize = 512

// shards returns the number of index keys for bound max and the bound of
// each (0: no bound).
func shards(max int) (n, per int) {
	if max <= 0 {
		return 1, 0
	}
	n = (max + shardSize - 1) / shardSize
	return n, (max + n - 1) / n
}

func shardKey(prefix string, id [8]byte, n int) string {
	return prefix + strconv.FormatUint(binary.BigEndian.Uint64(id[:])%uint64(n), 10) // #nosec G115 -- n > 0
}

// reserve counts id in the index at key until want. An id counted until at
// least need is left alone; a live id is extended and never refused; a new id
// is refused with full when the index holds max live ids (0: no bound).
// Expired ids make room. It returns the expiry the index holds for id.
func (b *bucketKV) reserve(ctx context.Context, key string, id [8]byte, need, want, now int64, max int, full error) (int64, error) {
	var held int64
	err := b.update(ctx, key, func(cur []byte, ok bool) ([]byte, error) {
		l, err := decodeLeases(cur, ok)
		if err != nil {
			return nil, err
		}
		for k, exp := range l {
			if exp <= now {
				delete(l, k)
			}
		}
		e, live := l[id]
		switch {
		case live && e >= need:
			held = e
			return nil, nil
		case !live && max > 0 && len(l) >= max:
			return nil, full
		}
		l[id], held = want, want
		return l.encode(), nil
	})
	return held, err
}

// release removes id from the index at key.
func (b *bucketKV) release(ctx context.Context, key string, id [8]byte) error {
	return b.update(ctx, key, func(cur []byte, ok bool) ([]byte, error) {
		l, err := decodeLeases(cur, ok)
		if err != nil {
			return nil, err
		}
		if _, ok := l[id]; !ok {
			return nil, nil
		}
		delete(l, id)
		return l.encode(), nil
	})
}

// reserveOwned counts id until exp in its owner's index (r.<mac(k, agent,
// owner)>, within perOwner) and in its shard of the store-wide index
// (q.<shard>, n keys sharing max); a zero bound never refuses. The owner's
// bound is checked first: a store-wide refusal releases the owner's entry.
func (b *bucketKV) reserveOwned(ctx context.Context, k []byte, owner string, id [8]byte, exp, now int64, perOwner, max, n int) error {
	ak := "r." + keyID(mac(k, "agent", owner))
	if _, err := b.reserve(ctx, ak, id, exp, exp, now, perOwner, ports.ErrLimit); err != nil {
		return err
	}
	per := 0
	if max > 0 {
		per = (max + n - 1) / n
	}
	_, err := b.reserve(ctx, shardKey("q.", id, n), id, exp, exp, now, per, ports.ErrCapacity)
	if errors.Is(err, ports.ErrCapacity) {
		if rerr := b.release(ctx, ak, id); rerr != nil {
			return errors.Join(err, rerr)
		}
	}
	return err
}

// counted is a JSON record with a write counter and an expiry.
type counted interface {
	counts() (writes uint64, expires time.Time)
}

// readRecord reads the JSON record at key and compares it with snap, what
// this replica knew of it before the read (w.before): a lost write is
// ErrStateLost, naming what. ok reports a record present, live one present
// and unexpired at now.
func readRecord[T counted](ctx context.Context, b *bucketKV, w *witness, key string, snap seen, now int64, what string) (v T, rev uint64, ok, live bool, err error) {
	cur, rev, ok, err := b.get(ctx, key)
	if err != nil {
		return v, 0, false, false, err
	}
	if ok {
		if err := json.Unmarshal(cur, &v); err != nil {
			return v, 0, false, false, fmt.Errorf("%w: %v", errBadRecord, err)
		}
	}
	writes, exp := v.counts()
	if w.check(key, snap, ok, writes, exp.UnixNano(), now) {
		return v, 0, false, false, fmt.Errorf("%w (%s)", ErrStateLost, what)
	}
	return v, rev, ok, ok && exp.UnixNano() > now, nil
}

// memo is a bounded map of what this replica wrote or read. It is never the
// source of truth: when full it sweeps expired entries (at most once a
// second) and otherwise stops adding, which costs a store round trip or a
// loss check, never state.
type memo[K comparable, V any] struct {
	mu      sync.Mutex
	m       map[K]V
	max     int
	swept   int64
	expires func(V) int64
}

// with runs fn on the map under the lock; room reports whether fn may add a
// key.
func (c *memo[K, V]) with(now int64, fn func(m map[K]V, room bool)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[K]V{}
	}
	if len(c.m) >= c.max && now-c.swept >= int64(time.Second) {
		c.swept = now
		for k, v := range c.m {
			if c.expires(v) <= now {
				delete(c.m, k)
			}
		}
	}
	fn(c.m, len(c.m) < c.max)
}

// witness is the write counter of ADR-0041 amendment 3, per key: the most
// writes this replica saw a live record hold, and until when it is live.
type witness struct{ memo[string, seen] }

type seen struct {
	writes    uint64
	expires   int64
	lostUntil int64
}

func newWitness(size int) *witness {
	return &witness{memo[string, seen]{max: size, expires: func(s seen) int64 { return max(s.expires, s.lostUntil) }}}
}

// lost reports a read that lost acknowledged writes: the record is absent
// (!ok) or holds fewer writes than s, what this replica knew of it, while s
// is still live at now (ADR-0041 amendment 3).
func (s seen) lost(ok bool, writes uint64, now int64) bool {
	return s.expires > now && (!ok || writes < s.writes)
}

// before is what this replica knew of key before it reads it: a read is
// compared with what had completed when it started, never with a write that
// raced it.
func (w *witness) before(key string, now int64) (s seen) {
	w.with(now, func(m map[string]seen, _ bool) { s = m[key] })
	return s
}

// check compares what the store returned for key (ok: present, with writes
// and expires) with snap, what this replica knew before the read. The record
// is lost when it is absent or holds fewer writes while snap is live; it then
// reads as lost until that state would have expired. A live record is
// remembered.
func (w *witness) check(key string, snap seen, ok bool, writes uint64, expires, now int64) (lost bool) {
	w.with(now, func(m map[string]seen, room bool) {
		s, had := m[key]
		if had && s.expires <= now && s.lostUntil <= now {
			delete(m, key)
			s, had = seen{}, false
		}
		switch {
		case s.lostUntil > now:
			lost = true
		case snap.lost(ok, writes, now):
			s.lostUntil = max(s.expires, snap.expires)
			lost = true
		}
		if ok && expires > now && !lost {
			s.writes, s.expires = max(s.writes, writes), max(s.expires, expires)
		}
		if s != (seen{}) && (had || room) {
			m[key] = s
		}
	})
	return lost
}

// wrote records a write this replica made: the record now holds writes and
// is live until expires.
func (w *witness) wrote(key string, writes uint64, expires, now int64) {
	w.with(now, func(m map[string]seen, room bool) {
		s, had := m[key]
		if !had && !room {
			return
		}
		s.writes, s.expires = writes, max(s.expires, expires)
		m[key] = s
	})
}
