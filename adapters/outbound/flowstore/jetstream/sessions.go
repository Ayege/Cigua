package jetstream

import (
	"context"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Sessions is a ports.SessionStore on a JetStream key-value bucket:
// the session features of ADR-0036, shared by every guard replica, so a
// session spread over replicas is assessed whole.
//
// Keys, under the current HMAC key k:
//
//	s.<mac(k, session, key)>  the session's (or identity's) features
//
// Each record carries its own TTL (a per-message TTL just past the
// session's), so the bucket keeps only live state whatever TTL a profile
// sets. Turn hashes are encrypted under a key derived from k (AES, one block
// each), so the bucket holds no hash of the text, while the core still
// compares them. As in the other stores, every write is a compare-and-swap,
// each record carries a MAC and a write counter, and a record written under
// the previous key is read during a rotation. Session assessment fails open
// (ADR-0036): a lost or forged record is reported once and replaced, so the
// session is assessed again from that turn on.
type Sessions struct {
	b       *bucketKV
	keys    Keys
	ciphers []cipher.Block // per keys.all(): encrypts turn hashes
	witness *witness
	leases  *agentLeases
}

var _ ports.SessionStore = (*Sessions)(nil)

// sessionWitness bounds the sessions whose write counters a replica
// remembers (the memory store's session bound).
const sessionWitness = 50000

func newSessions(b *bucketKV, keys Keys, leases *agentLeases) *Sessions {
	s := &Sessions{b: b, keys: keys, witness: newWitness(sessionWitness), leases: leases}
	for _, k := range keys.all() {
		s.ciphers = append(s.ciphers, subkey(k, "session-turn-hash"))
	}
	return s
}

func sessionKey(k []byte, key string) string { return "s." + keyID(mac(k, "session", key)) }

// agentLeases bounds the live keys of one agent identity in the session
// bucket. Keys, under the current HMAC key k:
//
//	a.<mac(k, purpose, agent)>  a lease per live key of the agent
//
// A lease is held renew past the key's expiry, so a busy key renews it once
// per renew and the bound counts a key for up to that long after its last
// write; it over-counts, it never under-counts. This replica remembers the
// leases it holds, so a turn reads the index only when its lease needs
// renewing. The index carries a per-message TTL, its last lease's.
type agentLeases struct {
	b       *bucketKV
	keys    Keys
	purpose string
	max     int
	counted *memo[[8]byte, int64] // key id: leased until (this replica's view)
}

func newAgentLeases(b *bucketKV, keys Keys, purpose string, perAgent int) *agentLeases {
	return &agentLeases{b: b, keys: keys, purpose: purpose, max: perAgent,
		counted: &memo[[8]byte, int64]{max: sessionWitness, expires: func(v int64) int64 { return v }}}
}

// hold leases the key whose id is id for agent until at least exp: a new
// key past the bound is ports.ErrLimit, a live one is never refused.
func (l *agentLeases) hold(ctx context.Context, agent string, id [8]byte, exp, now int64, renew time.Duration) error {
	known := false
	l.counted.with(now, func(m map[[8]byte]int64, _ bool) { known = m[id] >= exp })
	if known {
		return nil
	}
	ak := "a." + keyID(mac(l.keys.Current, l.purpose, agent))
	held, err := l.b.reserve(ctx, ak, id, exp, exp+int64(renew), now, l.max, ports.ErrLimit)
	if err != nil {
		return err
	}
	l.counted.with(now, func(m map[[8]byte]int64, room bool) {
		if _, had := m[id]; had || room {
			m[id] = held
		}
	})
	return nil
}

// sessionRecord is one stored session: the core's state, until when it is
// live and how many writes it holds.
type sessionRecord struct {
	expires int64
	writes  uint64
	state   domain.SessionState
}

// Encoding (big endian, times in Unix nanoseconds, 0 for the zero time):
// version, expires, writes, last, the counts of turns, blocks and exfil
// times and the length of the link, then each turn (time, level, direction,
// encrypted hash), the times and the link (a conversation hash).
const (
	sessionHeader = 1 + 8 + 8 + 8 + 4*2
	turnLen       = 8 + 8 + 1 + hashLen
)

func nanos(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

func fromNanos(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}

func (r sessionRecord) encode(c cipher.Block) ([]byte, error) {
	st := r.state
	counts := []int{len(st.Turns), len(st.Blocks), len(st.Exfil), len(st.Link)}
	if slices.Max(counts) > math.MaxUint16 {
		return nil, errors.New("flow store: session state too large")
	}
	b := make([]byte, 0, sessionHeader+turnLen*len(st.Turns)+8*(len(st.Blocks)+len(st.Exfil))+len(st.Link))
	b = append(b, recordVersion)
	b = binary.BigEndian.AppendUint64(b, uint64(r.expires)) // #nosec G115 -- Unix nanoseconds
	b = binary.BigEndian.AppendUint64(b, r.writes)
	b = binary.BigEndian.AppendUint64(b, uint64(nanos(st.Last))) // #nosec G115 -- Unix nanoseconds
	for _, n := range counts {
		b = binary.BigEndian.AppendUint16(b, uint16(n)) // #nosec G115 -- checked above
	}
	dirs := domain.Directions()
	for _, t := range st.Turns {
		d := slices.Index(dirs, t.Direction)
		if d < 0 {
			return nil, fmt.Errorf("flow store: session turn with direction %q", t.Direction)
		}
		b = binary.BigEndian.AppendUint64(b, uint64(nanos(t.At))) // #nosec G115 -- Unix nanoseconds
		b = binary.BigEndian.AppendUint64(b, math.Float64bits(t.Level))
		b = append(b, byte(d))
		var h [hashLen]byte
		c.Encrypt(h[:], t.Hash[:])
		b = append(b, h[:]...)
	}
	for _, ts := range [][]time.Time{st.Blocks, st.Exfil} {
		for _, t := range ts {
			b = binary.BigEndian.AppendUint64(b, uint64(nanos(t))) // #nosec G115 -- Unix nanoseconds
		}
	}
	return append(b, st.Link...), nil
}

func decodeSession(b []byte, c cipher.Block) (sessionRecord, error) {
	if len(b) < sessionHeader || b[0] != recordVersion {
		return sessionRecord{}, errBadRecord
	}
	u64 := func(p int) int64 { return int64(binary.BigEndian.Uint64(b[p:])) } // #nosec G115 -- written by encode
	r := sessionRecord{expires: u64(1), writes: binary.BigEndian.Uint64(b[9:])}
	r.state.Last = fromNanos(u64(17))
	n := func(i int) int { return int(binary.BigEndian.Uint16(b[25+2*i:])) }
	nt, nb, ne, nl := n(0), n(1), n(2), n(3)
	if len(b) != sessionHeader+turnLen*nt+8*(nb+ne)+nl {
		return sessionRecord{}, errBadRecord
	}
	dirs := domain.Directions()
	p := sessionHeader
	if nt > 0 {
		r.state.Turns = make([]domain.SessionTurn, 0, nt)
	}
	for range nt {
		if int(b[p+16]) >= len(dirs) {
			return sessionRecord{}, errBadRecord
		}
		t := domain.SessionTurn{At: fromNanos(u64(p)), Level: math.Float64frombits(binary.BigEndian.Uint64(b[p+8:])), Direction: dirs[b[p+16]]}
		c.Decrypt(t.Hash[:], b[p+17:p+33])
		r.state.Turns = append(r.state.Turns, t)
		p += turnLen
	}
	times := func(n int) []time.Time {
		if n == 0 {
			return nil
		}
		out := make([]time.Time, 0, n)
		for range n {
			out = append(out, fromNanos(u64(p)))
			p += 8
		}
		return out
	}
	r.state.Blocks, r.state.Exfil = times(nb), times(ne)
	r.state.Link = string(b[p:])
	return r, nil
}

// load reads the record at sk, the session's key name under keys.all()[ki]
// (0: current, 1: previous): a replica writes a session only under its own
// current key, so that key sealed the record and encrypted its turn hashes.
// A record that verifies under no key reads as empty and is reported
// (forged); it is still present, so the next write replaces it.
func (s *Sessions) load(ctx context.Context, sk string, ki int) (rec sessionRecord, rev uint64, present bool, forged, err error) {
	val, rev, ok, err := s.b.get(ctx, sk)
	switch {
	case errors.Is(err, ErrTampered):
		return sessionRecord{}, rev, true, err, nil
	case err != nil || !ok:
		return sessionRecord{}, rev, false, nil, err
	}
	rec, err = decodeSession(val, s.ciphers[ki])
	return rec, rev, true, nil, err
}

// Update implements ports.SessionStore. It returns the state with
// ErrStateLost when the record is gone or older than this replica saw it
// while it should still be live, or with ErrTampered when it does not
// verify; in both cases the update went in over an empty state.
func (s *Sessions) Update(ctx context.Context, agent, key string, now time.Time, ttl time.Duration, fn func(*domain.SessionState)) (domain.SessionState, error) {
	if ttl <= 0 {
		return domain.SessionState{}, fmt.Errorf("flow store: session TTL %s must be positive", ttl)
	}
	ctx, cancel := context.WithTimeout(ctx, s.b.timeout)
	defer cancel()
	sum := mac(s.keys.Current, "session", key)
	sk := "s." + keyID(sum)
	t, exp := now.UnixNano(), now.Add(ttl).UnixNano()
	// The lease covers the write below: a key past the agent's bound is
	// refused before anything is written. It is held a TTL past the write,
	// so a busy session renews it once per TTL.
	if err := s.leases.hold(ctx, agent, leaseID(sum), exp, t, ttl); err != nil {
		return domain.SessionState{}, err
	}
	unlock, err := s.b.lock(ctx, sk)
	if err != nil {
		return domain.SessionState{}, err
	}
	defer unlock()
	snap := s.witness.before(sk, t)
	for attempt := range maxRetries {
		rec, rev, present, found, err := s.load(ctx, sk, 0)
		if err != nil {
			return domain.SessionState{}, err
		}
		if !present && len(s.ciphers) > 1 {
			// A session written under the previous key moves to the current one.
			if rec, _, _, found, err = s.load(ctx, sessionKey(s.keys.Previous, key), 1); err != nil {
				return domain.SessionState{}, err
			}
		}
		if found == nil && snap.lost(present, rec.writes, t) {
			found = fmt.Errorf("%w (session)", ErrStateLost)
		}
		var st domain.SessionState
		if rec.expires > t {
			st = rec.state
		}
		fn(&st)
		next := sessionRecord{expires: exp, writes: rec.writes + 1, state: st}
		b, err := next.encode(s.ciphers[0])
		if err != nil {
			return domain.SessionState{}, err
		}
		// NATS keeps the record past the latest expiry any write gave it, so
		// no replica sees a record it read as live vanish (a profile with a
		// shorter TTL may write the same key).
		life := time.Duration(max(exp, rec.expires) - t)
		conflict, err := s.b.putTTL(ctx, sk, b, rev, present, max(bucketTTL(life), time.Second))
		if err != nil {
			return domain.SessionState{}, err
		}
		if !conflict {
			s.witness.wrote(sk, next.writes, exp, t)
			return st, found
		}
		if err := backoff(ctx, attempt); err != nil {
			return domain.SessionState{}, err
		}
	}
	return domain.SessionState{}, fmt.Errorf("flow store: session: %d concurrent writes in a row", maxRetries)
}
