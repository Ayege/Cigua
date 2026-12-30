package jetstream

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// PlaybookRuns is a ports.PlaybookRunStore on a JetStream key-value bucket
// (T113), so N guard replicas allow a playbook's maxRuns runs between
// them, not N times that.
//
// Key, under the current HMAC key k:
//
//	p.<mac(k, playbook, name)>  the playbook's runs in the window, and the agents
//	                            acted on in it, each as a keyed hash with its time
//
// One record holds both, so one compare-and-swap decides a trigger: of
// replicas asking at once, the ones whose swap fails read the record again.
// The playbook and agent names are in the key and the hashes only. Each
// write renews the record until its window ends, and the bucket's TTL is
// past the longest window (domain.MaxPlaybookWindow), so a record outlives
// every entry in it. The record holds at most Config's bound of agents
// (domain.MaxPlaybookSeen, held to the server's message size): past it a
// trigger for a new agent is domain.AdmitDropped.
//
// During a key rotation an agent acted on under the previous key is not
// acted on again, and runs recorded under it count toward the limit.
type PlaybookRuns struct {
	b       *bucketKV
	keys    Keys
	maxSeen int
	witness *witness
}

var _ ports.PlaybookRunStore = (*PlaybookRuns)(nil)

// maxPlaybooks bounds the records this replica remembers the write counters
// of.
const maxPlaybooks = 1024

// playbookEntryLen is what one remembered agent takes in a record's JSON: the
// keyed hash in hex and a time, with the quotes and separators.
const playbookEntryLen = 64

// playbookRoom is what the record's other fields, the runs among them (at
// most domain.MaxPlaybookRuns times), take in bytes.
const playbookRoom = 8192

func newPlaybookRuns(b *bucketKV, keys Keys, maxPayload int64) *PlaybookRuns {
	maxSeen := int((maxPayload - playbookRoom - tagLen) / playbookEntryLen)
	return &PlaybookRuns{b: b, keys: keys, maxSeen: max(1, min(domain.MaxPlaybookSeen, maxSeen)), witness: newWitness(maxPlaybooks)}
}

// playbookRecord is a stored playbook state.
type playbookRecord struct {
	domain.PlaybookRuns
	Writes    uint64    `json:"writes"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (r playbookRecord) counts() (uint64, time.Time) { return r.Writes, r.ExpiresAt }

const playbookWhat = "playbook rate limit"

func playbookKey(k []byte, playbook string) string {
	return "p." + keyID(mac(k, "playbook", playbook))
}

// playbookAgentID is an agent's entry in a record under k.
func playbookAgentID(k []byte, playbook, agent string) string {
	id := leaseID(mac(k, "playbook-agent", playbook, agent))
	return hex.EncodeToString(id[:])
}

// Admit implements ports.PlaybookRunStore.
func (s *PlaybookRuns) Admit(ctx context.Context, playbook, agent string, now time.Time, window time.Duration, maxRuns int) (domain.PlaybookAdmission, error) {
	if window <= 0 || window > domain.MaxPlaybookWindow {
		return 0, fmt.Errorf("flow store: playbook window %s is outside 0 to %s", window, domain.MaxPlaybookWindow)
	}
	ctx, cancel := context.WithTimeout(ctx, s.b.timeout)
	defer cancel()
	t, cutoff := now.UnixNano(), now.Add(-window)
	carried := 0
	for _, k := range s.keys.all()[1:] { // the previous key, while rotating
		key := playbookKey(k, playbook)
		prev, _, _, live, err := readRecord[playbookRecord](ctx, s.b, s.witness, key, s.witness.before(key, t), t, playbookWhat)
		if err != nil {
			return 0, err
		}
		if !live {
			continue
		}
		if at, ok := prev.Seen[playbookAgentID(k, playbook, agent)]; ok && at.After(cutoff) {
			return domain.AdmitSkip, nil
		}
		for _, r := range prev.Runs {
			if r.After(cutoff) {
				carried++
			}
		}
	}
	k := s.keys.Current
	key, id := playbookKey(k, playbook), playbookAgentID(k, playbook, agent)
	snap := s.witness.before(key, t)
	for attempt := range maxRetries {
		rec, rev, ok, live, err := readRecord[playbookRecord](ctx, s.b, s.witness, key, snap, t, playbookWhat)
		if err != nil {
			return 0, err
		}
		if !live {
			rec = playbookRecord{Writes: rec.Writes}
		}
		adm := rec.Admit(id, now, window, maxRuns-carried, s.maxSeen)
		if adm == domain.AdmitSkip || adm == domain.AdmitDropped {
			return adm, nil // nothing to record
		}
		rec.Writes++
		// Each replica stamps with its own clock: a replica behind the
		// others does not end the record before the entries they wrote.
		rec.ExpiresAt = laterOf(rec.ExpiresAt, now.Add(window))
		v, err := json.Marshal(rec)
		if err != nil {
			return 0, err
		}
		conflict, err := s.b.put(ctx, key, v, rev, ok)
		if err != nil {
			return 0, err
		}
		if !conflict {
			s.witness.wrote(key, rec.Writes, rec.ExpiresAt.UnixNano(), t)
			return adm, nil
		}
		if err := backoff(ctx, attempt); err != nil {
			return 0, err
		}
	}
	return 0, fmt.Errorf("flow store: %s: %d concurrent writes in a row", playbookWhat, maxRetries)
}
