package jetstream

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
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

// itemSet is one reasoning key: the keyed hashes of the items issued to it,
// sorted, each with its expiry.
type itemSet struct {
	writes uint64
	items  []item
}

type item struct {
	hash    [hashLen]byte
	expires int64
}

const (
	itemHeader = 1 + 8 + 4 // version, writes, count
	itemLen    = hashLen + 8
)

func decodeItemSet(b []byte, ok bool) (itemSet, error) {
	if !ok {
		return itemSet{}, nil
	}
	if len(b) < itemHeader || b[0] != recordVersion {
		return itemSet{}, errBadRecord
	}
	n := int(binary.BigEndian.Uint32(b[9:]))
	if len(b) != itemHeader+n*itemLen {
		return itemSet{}, errBadRecord
	}
	s := itemSet{writes: binary.BigEndian.Uint64(b[1:]), items: make([]item, n)}
	for i := range s.items {
		p := itemHeader + i*itemLen
		copy(s.items[i].hash[:], b[p:])
		s.items[i].expires = int64(binary.BigEndian.Uint64(b[p+hashLen:])) // #nosec G115 -- a time written by encode
	}
	return s, nil
}

func (s itemSet) encode() []byte {
	b := make([]byte, itemHeader, itemHeader+len(s.items)*itemLen)
	b[0] = recordVersion
	binary.BigEndian.PutUint64(b[1:], s.writes)
	binary.BigEndian.PutUint32(b[9:], uint32(len(s.items))) // #nosec G115 -- bounded by the message size
	for _, it := range s.items {
		b = append(b, it.hash[:]...)
		b = binary.BigEndian.AppendUint64(b, uint64(it.expires)) // #nosec G115 -- Unix nanoseconds
	}
	return b
}

// expires is when the last item expires (0: none).
func (s itemSet) expires() int64 {
	var e int64
	for _, it := range s.items {
		e = max(e, it.expires)
	}
	return e
}

// sweep drops the items expired at now.
func (s *itemSet) sweep(now int64) {
	s.items = slices.DeleteFunc(s.items, func(it item) bool { return it.expires <= now })
}

func cmpItem(it item, h [hashLen]byte) int { return cmpHash(it.hash, h) }

// expiry returns h's expiry, when the set holds it.
func (s itemSet) expiry(h [hashLen]byte) (int64, bool) {
	i, ok := slices.BinarySearchFunc(s.items, h, cmpItem)
	if !ok {
		return 0, false
	}
	return s.items[i].expires, true
}

// fresh counts the distinct hashes of hs the set does not hold.
func (s itemSet) fresh(hs [][hashLen]byte) int {
	var seen map[[hashLen]byte]bool // only for new hashes: a renewal needs none
	for _, h := range hs {
		if _, ok := s.expiry(h); !ok {
			if seen == nil {
				seen = make(map[[hashLen]byte]bool, len(hs))
			}
			seen[h] = true
		}
	}
	return len(seen)
}

// add adds hs to s in order, each live until exp: a hash s holds is
// renewed, and new hashes are added up to cut of them. stopped reports a
// new hash past cut; it and every hash after it are left out, as in the
// memory store. changed reports whether s changed. A renewal, the request
// path, updates the expiries in place.
func (s *itemSet) add(hs [][hashLen]byte, exp int64, cut int) (changed, stopped bool) {
	n := len(s.items) // s.items[:n] is sorted; new hashes are appended, then sorted in
	var added map[[hashLen]byte]bool
	for _, h := range hs {
		if i, ok := slices.BinarySearchFunc(s.items[:n], h, cmpItem); ok {
			if s.items[i].expires < exp {
				s.items[i].expires, changed = exp, true
			}
			continue
		}
		if added[h] {
			continue
		}
		if len(added) == cut {
			stopped = true
			break
		}
		if added == nil {
			added = make(map[[hashLen]byte]bool, min(len(hs), cut))
		}
		added[h] = true
		s.items = append(s.items, item{hash: h, expires: exp})
	}
	if len(added) > 0 {
		slices.SortFunc(s.items, func(a, b item) int { return cmpHash(a.hash, b.hash) })
		changed = true
	}
	return changed, stopped
}

// tallies is a counted index: entry id (one reasoning key) to how many live
// hashes it holds and until when. One entry counts a key's hashes, where
// leases would take one entry per hash.
type tallies map[[8]byte]tally

type tally struct {
	count uint32
	until int64
}

const tallyLen = 8 + 4 + 8

func decodeTallies(b []byte, ok bool) (tallies, error) {
	t := tallies{}
	if !ok {
		return t, nil
	}
	if len(b) < 1 || b[0] != recordVersion || (len(b)-1)%tallyLen != 0 {
		return nil, errBadRecord
	}
	for p := 1; p < len(b); p += tallyLen {
		var id [8]byte
		copy(id[:], b[p:])
		t[id] = tally{count: binary.BigEndian.Uint32(b[p+8:]), until: int64(binary.BigEndian.Uint64(b[p+12:]))} // #nosec G115 -- a time written by encode
	}
	return t, nil
}

func (t tallies) encode() []byte {
	ids := slices.SortedFunc(maps.Keys(t), func(a, b [8]byte) int { return bytes.Compare(a[:], b[:]) })
	b := make([]byte, 1, 1+tallyLen*len(t))
	b[0] = recordVersion
	for _, id := range ids {
		b = append(b, id[:]...)
		b = binary.BigEndian.AppendUint32(b, t[id].count)
		b = binary.BigEndian.AppendUint64(b, uint64(t[id].until)) // #nosec G115 -- Unix nanoseconds
	}
	return b
}

// tally counts want live hashes for id until until in the counted index at
// key, which holds at most share live hashes (0: no bound). base of them,
// the hashes id holds already, are counted whatever the bound; of the rest
// it grants as many as fit. A live entry never shrinks, so a lost race over
// id's record over-counts and never under-counts. An entry held until at
// least until is left alone, and one written is held renew past until, so a
// busy id rewrites the record once per renew (0: at every extension). It
// returns base plus the hashes granted.
func (b *bucketKV) tally(ctx context.Context, key string, id [8]byte, base, want int, until, now int64, share int, renew time.Duration) (int, error) {
	var granted int
	err := b.update(ctx, key, func(cur []byte, ok bool) ([]byte, error) {
		t, err := decodeTallies(cur, ok)
		if err != nil {
			return nil, err
		}
		others := 0
		for k, e := range t {
			switch {
			case e.until <= now:
				delete(t, k)
			case k != id:
				others += int(e.count)
			}
		}
		held := t[id]
		counted := int(held.count)
		granted = want
		if share > 0 && others+want > share {
			granted = min(want, max(base, counted, share-others))
		}
		n := max(granted, counted)
		if n == 0 || n == counted && held.until >= until {
			return nil, nil
		}
		t[id] = tally{count: uint32(n), until: max(until+int64(renew), held.until)} // #nosec G115 -- bounded by the per-key bound
		return t.encode(), nil
	})
	return granted, err
}

// expiries are per-label expiries: the agent-wide labels (AgentLive).
type expiries [agentLabels]int64

func decodeExpiries(b []byte, ok bool) (expiries, error) {
	var e expiries
	if !ok {
		return e, nil
	}
	if len(b) != 1+8*agentLabels || b[0] != recordVersion {
		return e, errBadRecord
	}
	for i := range e {
		e[i] = int64(binary.BigEndian.Uint64(b[1+8*i:])) // #nosec G115 -- a time written by encode
	}
	return e, nil
}

func (e expiries) encode() []byte {
	b := make([]byte, 1+8*agentLabels)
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
// is refused with full when the index holds limit live ids (0: no bound).
// Expired ids make room. It returns the expiry the index holds for id. In a
// bucket whose records carry their own TTL the index lives until its last
// id expires.
func (b *bucketKV) reserve(ctx context.Context, key string, id [8]byte, need, want, now int64, limit int, full error) (int64, error) {
	var held int64
	err := b.updateUntil(ctx, key, now, func(cur []byte, ok bool) ([]byte, int64, error) {
		l, err := decodeLeases(cur, ok)
		if err != nil {
			return nil, 0, err
		}
		var until int64 // the last expiry, when the bucket keeps records by their own TTL
		for k, exp := range l {
			if exp <= now {
				delete(l, k)
			} else if b.ownTTL {
				until = max(until, exp)
			}
		}
		e, live := l[id]
		switch {
		case live && e >= need:
			held = e
			return nil, 0, nil
		case !live && limit > 0 && len(l) >= limit:
			return nil, 0, full
		}
		l[id], held = want, want
		if b.ownTTL {
			until = max(until, want)
		}
		return l.encode(), until, nil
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

// reserveOwned counts id until want, as reserve does with need, in its
// owner's index (r.<mac(k, agent, owner)>, within perOwner) and in its shard
// of the store-wide index (q.<shard>, n keys sharing max); a zero bound never
// refuses. The owner's bound is checked first: a store-wide refusal releases
// the owner's entry. It returns the earlier of the expiries the two indexes
// hold for id.
func (b *bucketKV) reserveOwned(ctx context.Context, k []byte, owner string, id [8]byte, need, want, now int64, perOwner, max, n int) (int64, error) {
	ak := "r." + keyID(mac(k, "agent", owner))
	owned, err := b.reserve(ctx, ak, id, need, want, now, perOwner, ports.ErrLimit)
	if err != nil {
		return 0, err
	}
	per := 0
	if max > 0 {
		per = (max + n - 1) / n
	}
	all, err := b.reserve(ctx, shardKey("q.", id, n), id, need, want, now, per, ports.ErrCapacity)
	if errors.Is(err, ports.ErrCapacity) {
		if rerr := b.release(ctx, ak, id); rerr != nil {
			return 0, errors.Join(err, rerr)
		}
	}
	return min(owned, all), err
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
