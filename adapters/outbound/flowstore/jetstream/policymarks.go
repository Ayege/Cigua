package jetstream

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/ayege/cigua/core/ports"
)

// PolicyMarks is a ports.PolicyMarkStore on a JetStream key-value bucket
// (ADR-0045): the newest signed_at any guard loaded for each policy
// directory, so a new pod, or one whose own state is gone, refuses an older
// signed bundle.
//
// Key, under the current HMAC key k:
//
//	m.<mac(k, policy-mark, dir)>  the mark
//
// The directory is in the key's MAC only. A mark is raised by
// compare-and-swap and never lowered: whoever writes an older bundle, or
// raises with an older time, changes nothing. A record that does not verify
// under the deployment's keys is ErrTampered, so a mark cannot be lowered or
// forged by someone without the key, and a record this replica wrote or
// read that is gone is ErrStateLost (amendment 3); both fail closed in the
// guard. The bucket has no TTL and refuses writes when full (DiscardNew), so
// a mark is never dropped to make room. A pod that finds no record has no
// mark for the directory: a new deployment, or one whose bucket was
// deleted, which only the NATS permissions of the guard's user can prevent
// (deny the guard delete and purge on the bucket's subjects).
//
// During a key rotation a mark under the previous key counts, and a raise
// writes the later of the two under the current key.
type PolicyMarks struct {
	b       *bucketKV
	keys    Keys
	witness *witness
}

var _ ports.PolicyMarkStore = (*PolicyMarks)(nil)

// maxPolicyDirs bounds the records this replica remembers the write counters
// of.
const maxPolicyDirs = 256

// policyMarkLife is how long a mark's record counts as live for the loss
// check: the bucket keeps it for ever.
const policyMarkLife = 100 * 365 * 24 * time.Hour

func newPolicyMarks(b *bucketKV, keys Keys) *PolicyMarks {
	return &PolicyMarks{b: b, keys: keys, witness: newWitness(maxPolicyDirs)}
}

// policyMarkRecord is a stored mark.
type policyMarkRecord struct {
	SignedAt  time.Time `json:"signed_at"`
	Writes    uint64    `json:"writes"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (r policyMarkRecord) counts() (uint64, time.Time) { return r.Writes, r.ExpiresAt }

const policyMarkWhat = "policy rollback mark"

func policyMarkKey(k []byte, dir string) string { return "m." + keyID(mac(k, "policy-mark", dir)) }

// read returns dir's mark under k, the record and its revision.
func (s *PolicyMarks) read(ctx context.Context, k []byte, dir string, now int64) (rec policyMarkRecord, rev uint64, ok bool, err error) {
	key := policyMarkKey(k, dir)
	rec, rev, ok, _, err = readRecord[policyMarkRecord](ctx, s.b, s.witness, key, s.witness.before(key, now), now, policyMarkWhat)
	return rec, rev, ok, err
}

// Marks implements ports.PolicyMarkStore. During a key rotation it reads
// both keys and keeps the later mark.
func (s *PolicyMarks) Marks(ctx context.Context, dirs []string) (map[string]time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, s.b.timeout)
	defer cancel()
	now := time.Now().UnixNano()
	out := map[string]time.Time{}
	for _, dir := range dirs {
		for _, k := range s.keys.all() {
			rec, _, ok, err := s.read(ctx, k, dir, now)
			if err != nil {
				return nil, err
			}
			if ok && rec.SignedAt.After(out[dir]) {
				out[dir] = rec.SignedAt
			}
		}
	}
	return out, nil
}

// Raise implements ports.PolicyMarkStore.
func (s *PolicyMarks) Raise(ctx context.Context, dir string, at time.Time) (time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, s.b.timeout)
	defer cancel()
	now := time.Now()
	t := now.UnixNano()
	at = at.UTC()
	var prev time.Time // the later mark under the previous key
	for _, k := range s.keys.all()[1:] {
		rec, _, ok, err := s.read(ctx, k, dir, t)
		if err != nil {
			return time.Time{}, err
		}
		if ok && rec.SignedAt.After(prev) {
			prev = rec.SignedAt
		}
	}
	k := s.keys.Current
	key := policyMarkKey(k, dir)
	for attempt := range maxRetries {
		cur, rev, ok, err := s.read(ctx, k, dir, t)
		if err != nil {
			return time.Time{}, err
		}
		mark := cur.SignedAt
		if ok && !at.After(mark) && !prev.After(mark) {
			return mark, nil
		}
		next := policyMarkRecord{SignedAt: laterOf(at, prev, mark), Writes: cur.Writes + 1, ExpiresAt: now.Add(policyMarkLife)}
		v, err := json.Marshal(next)
		if err != nil {
			return time.Time{}, err
		}
		conflict, err := s.b.put(ctx, key, v, rev, ok)
		if err != nil {
			return time.Time{}, err
		}
		if !conflict {
			s.witness.wrote(key, next.Writes, next.ExpiresAt.UnixNano(), t)
			return next.SignedAt, nil
		}
		if err := backoff(ctx, attempt); err != nil {
			return time.Time{}, err
		}
	}
	return time.Time{}, fmt.Errorf("flow store: %s: %d concurrent writes in a row", policyMarkWhat, maxRetries)
}

func laterOf(ts ...time.Time) time.Time {
	var out time.Time
	for _, t := range ts {
		if t.After(out) {
			out = t
		}
	}
	return out
}
