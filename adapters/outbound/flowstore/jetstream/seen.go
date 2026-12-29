package jetstream

import (
	"context"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/ayege/cigua/core/ports"
)

// SeenSessions is a ports.SessionSeenStore on the session bucket: the
// guard counts a session once across replicas by asking which replica saw it
// first.
//
// Key, under the current HMAC key k:
//
//	f.<mac(k, first-seen, agent, session)>  until when the session counts as seen
//
// A key holds an expiry only, and NATS removes it just past that (a
// per-message TTL), so the bucket keeps live sessions whatever the TTL. The
// ids are in the key's MAC only. One agent holds at most
// Config.SessionMaxPerAgent keys, in an index apart from its session
// features' so they never crowd those out: past it FirstSeen fails
// with ports.ErrLimit and the session stays uncounted. During a key
// rotation a session seen under the previous key is not new.
type SeenSessions struct {
	b      *bucketKV
	keys   Keys
	leases *agentLeases
}

var _ ports.SessionSeenStore = (*SeenSessions)(nil)

func seenKey(k []byte, agent, session string) string {
	key, _ := seenKeyID(k, agent, session)
	return key
}

// seenKeyID is seenKey with the key's lease id.
func seenKeyID(k []byte, agent, session string) (string, [8]byte) {
	sum := mac(k, "first-seen", agent, session)
	return "f." + keyID(sum), leaseID(sum)
}

// seenLen is the length of a key's value: version and expiry in Unix
// nanoseconds.
const seenLen = 1 + 8

// seenUntil reads the expiry of the record at key, 0 if none, and the
// revision to replace when ok.
func (s *SeenSessions) seenUntil(ctx context.Context, key string) (until int64, rev uint64, ok bool, err error) {
	val, rev, ok, err := s.b.get(ctx, key)
	if err != nil || !ok {
		return 0, rev, ok, err
	}
	if len(val) != seenLen || val[0] != recordVersion {
		return 0, rev, ok, errBadRecord
	}
	return int64(binary.BigEndian.Uint64(val[1:])), rev, ok, nil // #nosec G115 -- written by FirstSeen
}

// FirstSeen implements ports.SessionSeenStore. Of replicas asking at once
// one creates the key, or replaces the one that expired, and the others'
// compare-and-swap fails: exactly one is told it is first.
func (s *SeenSessions) FirstSeen(ctx context.Context, agent, session string, now time.Time, ttl time.Duration) (bool, error) {
	if ttl <= 0 {
		return false, fmt.Errorf("flow store: first-seen TTL %s must be positive", ttl)
	}
	ctx, cancel := context.WithTimeout(ctx, s.b.timeout)
	defer cancel()
	t, exp := now.UnixNano(), now.Add(ttl).UnixNano()
	for _, k := range s.keys.all()[1:] { // the previous key, while rotating
		if until, _, _, err := s.seenUntil(ctx, seenKey(k, agent, session)); err != nil || until > t {
			return false, err
		}
	}
	sk, id := seenKeyID(s.keys.Current, agent, session)
	val := binary.BigEndian.AppendUint64([]byte{recordVersion}, uint64(exp)) // #nosec G115 -- Unix nanoseconds
	for attempt := range maxRetries {
		until, rev, present, err := s.seenUntil(ctx, sk)
		if err != nil || until > t {
			return false, err
		}
		// A key is written once, so its lease ends with it.
		if err := s.leases.hold(ctx, agent, id, exp, t, 0); err != nil {
			return false, err
		}
		conflict, err := s.b.putTTL(ctx, sk, val, rev, present, max(bucketTTL(ttl), time.Second))
		if err != nil {
			return false, err
		}
		if !conflict {
			return true, nil
		}
		if err := backoff(ctx, attempt); err != nil {
			return false, err
		}
	}
	return false, fmt.Errorf("flow store: first-seen session: %d concurrent writes in a row", maxRetries)
}
