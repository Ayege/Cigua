package jetstream

import (
	"context"
	"crypto/cipher"
	"encoding/json"
	"fmt"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// A2ABindings is a ports.A2ABindingStore on a JetStream key-value bucket
// (ADR-0048), so every replica sees which identity owns an A2A
// context or task.
//
// Keys, under the current HMAC key k:
//
//	b.<mac(k, a2a, kind, id)>  the binding (owner, session, times)
//	r.<mac(k, agent, owner)>   the owner's live bindings (A2ABindingLimits.PerAgent)
//	q.<shard>                  live bindings (A2ABindingLimits.Max)
//
// A renewal writes the two indexes one renewal slack past the binding, and
// reads and writes them again only when the binding has outlived that, so an
// expired binding that was renewed counts for at most one slack more.
//
// The ref is in the key only. Get returns the owner and its session, so the
// value holds them encrypted under k (sealOwner): the bucket holds no agent
// or session id, as for flow state.
type A2ABindings struct {
	b       *bucketKV
	keys    Keys
	ttl     time.Duration
	shards  int
	witness *witness
	counted *memo[ownedID, int64] // counted in the indexes until (this replica's view)
}

// ownedID is a binding in its owner's index.
type ownedID struct {
	owner string
	id    [8]byte
}

var _ ports.A2ABindingStore = (*A2ABindings)(nil)

func newA2ABindings(b *bucketKV, keys Keys, ttl time.Duration, maxBindings int) *A2ABindings {
	n, _ := shards(maxBindings)
	return &A2ABindings{b: b, keys: keys, ttl: ttl, shards: n, witness: newWitness(maxBindings),
		counted: &memo[ownedID, int64]{max: maxBindings, expires: func(v int64) int64 { return v }}}
}

// a2aValue is a stored binding.
type a2aValue struct {
	Owner     []byte    `json:"owner"` // sealOwner
	Created   time.Time `json:"created"`
	ExpiresAt time.Time `json:"expires_at"`
	Writes    uint64    `json:"writes"`
}

func (v a2aValue) counts() (uint64, time.Time) { return v.Writes, v.ExpiresAt }

// a2aOwner is what a binding's Owner encrypts.
type a2aOwner struct {
	Agent   string `json:"a"`
	Session string `json:"s,omitempty"`
}

// ownerAEAD is AES-256-GCM with random nonces under a key derived from k.
func ownerAEAD(k []byte) (cipher.AEAD, error) {
	return cipher.NewGCMWithRandomNonce(subkey(k, "a2a-owner"))
}

// sealOwner encrypts o under k, bound to the record's key name.
func sealOwner(k []byte, key string, o a2aOwner) ([]byte, error) {
	aead, err := ownerAEAD(k)
	if err != nil {
		return nil, err
	}
	pt, err := json.Marshal(o)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nil, pt, []byte(key)), nil // #nosec G407 -- NewGCMWithRandomNonce draws the nonce and needs nil here
}

// openOwner decrypts what sealOwner returned; a value that does not open
// under k is ErrTampered.
func openOwner(k []byte, key string, sealed []byte) (a2aOwner, error) {
	var o a2aOwner
	aead, err := ownerAEAD(k)
	if err != nil {
		return o, err
	}
	pt, err := aead.Open(nil, nil, sealed, []byte(key))
	if err != nil {
		return o, fmt.Errorf("%w (key %s)", ErrTampered, key)
	}
	if err := json.Unmarshal(pt, &o); err != nil {
		return o, fmt.Errorf("%w: %v", errBadRecord, err)
	}
	return o, nil
}

func (v a2aValue) binding(ref domain.A2ARef, o a2aOwner) domain.A2ABinding {
	return domain.A2ABinding{Ref: ref, Agent: o.Agent, Session: o.Session, Created: v.Created, ExpiresAt: v.ExpiresAt}
}

const (
	// defaultMaxA2ABindings is the core's bound (app.A2ABindings).
	defaultMaxA2ABindings = 100000
	// a2aWhat names a binding in errors.
	a2aWhat = "A2A binding"
)

func a2aKey(k []byte, ref domain.A2ARef) (string, [8]byte) {
	sum := mac(k, "a2a", string(ref.Kind), ref.ID)
	return "b." + keyID(sum), leaseID(sum)
}

// Bind implements ports.A2ABindingStore. During a key rotation a live
// binding written under the previous key still holds its ref, and its
// owner's use moves it to the current key.
func (s *A2ABindings) Bind(ctx context.Context, b domain.A2ABinding, now time.Time, lim ports.A2ABindingLimits) (domain.A2ABinding, error) {
	if b.ExpiresAt.Sub(now) > s.ttl {
		return b, fmt.Errorf("flow store: A2A binding lives %s, past the bucket's %s", b.ExpiresAt.Sub(now), s.ttl)
	}
	ctx, cancel := context.WithTimeout(ctx, s.b.timeout)
	defer cancel()
	t := now.UnixNano()
	if len(s.keys.all()) > 1 {
		old, ok, err := s.get(ctx, s.keys.Previous, b.Ref, t)
		switch {
		case err != nil:
			return b, err
		case ok && old.Agent != b.Agent:
			return old, nil
		case ok:
			b.Session, b.Created = old.Session, old.Created
		}
	}
	k := s.keys.Current
	bk, id := a2aKey(k, b.Ref)
	exp := b.ExpiresAt.UnixNano()
	unlock, err := s.b.lock(ctx, bk)
	if err != nil {
		return b, err
	}
	defer unlock()
	snap := s.witness.before(bk, t)
	for attempt := range maxRetries {
		old, rev, ok, live, err := readRecord[a2aValue](ctx, s.b, s.witness, bk, snap, t, a2aWhat)
		if err != nil {
			return b, err
		}
		next := a2aValue{Owner: old.Owner, Created: old.Created, ExpiresAt: b.ExpiresAt, Writes: old.Writes + 1}
		o := a2aOwner{Agent: b.Agent, Session: b.Session}
		if live {
			if o, err = openOwner(k, bk, old.Owner); err != nil {
				return b, err
			}
		}
		switch {
		case live && (o.Agent != b.Agent || !b.ExpiresAt.After(old.ExpiresAt)):
			return old.binding(b.Ref, o), nil
		case live:
			// The owner's use renews it: the counts do not change.
			err = s.count(ctx, k, ownedID{b.Agent, id}, exp, exp+int64(slack(s.ttl)), t, ports.A2ABindingLimits{})
		default:
			next.Created = b.Created
			if next.Owner, err = sealOwner(k, bk, o); err == nil {
				err = s.count(ctx, k, ownedID{b.Agent, id}, exp, exp, t, lim)
			}
		}
		if err != nil {
			return b, err
		}
		v, err := json.Marshal(next)
		if err != nil {
			return b, err
		}
		conflict, err := s.b.put(ctx, bk, v, rev, ok)
		if err != nil {
			return b, err
		}
		if !conflict {
			s.witness.wrote(bk, next.Writes, exp, t)
			return next.binding(b.Ref, o), nil
		}
		if err := backoff(ctx, attempt); err != nil {
			return b, err
		}
	}
	return b, fmt.Errorf("flow store: %s: %d concurrent writes in a row", a2aWhat, maxRetries)
}

// count keeps the binding in its owner's index and in the store-wide one
// until at least need, writing until want (bucketKV.reserveOwned). One this
// replica knows to be counted that long costs no store operation.
func (s *A2ABindings) count(ctx context.Context, k []byte, o ownedID, need, want, now int64, lim ports.A2ABindingLimits) error {
	known := false
	s.counted.with(now, func(m map[ownedID]int64, _ bool) { known = m[o] >= need })
	if known {
		return nil
	}
	held, err := s.b.reserveOwned(ctx, k, o.owner, o.id, need, want, now, lim.PerAgent, lim.Max, s.shards)
	if err != nil {
		return err
	}
	s.counted.with(now, func(m map[ownedID]int64, room bool) {
		if _, had := m[o]; had || room {
			m[o] = held
		}
	})
	return nil
}

// Get implements ports.A2ABindingStore. During a key rotation it also reads
// the binding written under the previous key.
func (s *A2ABindings) Get(ctx context.Context, ref domain.A2ARef, now time.Time) (domain.A2ABinding, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, s.b.timeout)
	defer cancel()
	for _, k := range s.keys.all() {
		if b, ok, err := s.get(ctx, k, ref, now.UnixNano()); err != nil || ok {
			return b, ok, err
		}
	}
	return domain.A2ABinding{}, false, nil
}

func (s *A2ABindings) get(ctx context.Context, k []byte, ref domain.A2ARef, now int64) (domain.A2ABinding, bool, error) {
	bk, _ := a2aKey(k, ref)
	v, _, _, live, err := readRecord[a2aValue](ctx, s.b, s.witness, bk, s.witness.before(bk, now), now, a2aWhat)
	if err != nil || !live {
		return domain.A2ABinding{}, false, err
	}
	o, err := openOwner(k, bk, v.Owner)
	if err != nil {
		return domain.A2ABinding{}, false, err
	}
	return v.binding(ref, o), true, nil
}
