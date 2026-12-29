// Package jetstream keeps information-flow state, task plans, A2A bindings,
// encrypted reasoning items and session features in NATS JetStream
// key-value buckets that every guard replica shares (ADR-0041, ADR-0036),
// behind ports.ProvenanceStore, ports.PlanStore, ports.A2ABindingStore,
// ports.ReasoningItemStore, ports.SessionStore, ports.SessionSeenStore,
// ports.PlaybookRunStore and ports.PolicyMarkStore. It needs NATS server 2.14 or later.
//
//   - Every update is a compare-and-swap on the key's revision, so records
//     from two replicas union instead of overwriting each other.
//   - Keys and value hashes are HMAC-SHA256 under a per-deployment key, with a
//     grace window in which the previous key is looked up too. Every record
//     carries a MAC under the key, so a record written without it fails
//     closed (ErrTampered).
//   - The buckets use file storage, three replicas by default and
//     allow_direct off, so reads go to the stream leader.
//   - Each record carries a write counter, and each replica remembers the
//     counters it wrote or read. A record that is gone, or holds fewer writes,
//     while it should still be live means the store lost acknowledged writes:
//     Lookup and Get then return ErrStateLost, which the core fails closed on
//     like any store error (amendment 3).
package jetstream

import (
	"bytes"
	"cmp"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/internal/keyfile"
)

// Errors that fail closed in the core.
var (
	// ErrStateLost reports a record this replica wrote or read that the
	// store no longer holds while it should still be live (ADR-0041
	// amendment 3).
	ErrStateLost = errors.New("flow store: a live record is gone or older than this replica saw it; the store lost acknowledged writes")
	// ErrTampered reports a record whose MAC verifies under none of the
	// deployment's keys: someone without the key wrote it.
	ErrTampered = errors.New("flow store: a record does not verify under the deployment's keys")
)

// Defaults.
const (
	DefaultBucket   = "cigua-flow"
	DefaultReplicas = 3
	DefaultTimeout  = time.Second
	// The connection is dropped and made again after maxPingsOut pings
	// without an answer.
	pingInterval = 2 * time.Second
	maxPingsOut  = 2
	// A cluster that has just formed answers a bucket's creation late or
	// not at all: it is asked again for startTimeout.
	startTimeout = 60 * time.Second
	askTimeout   = 5 * time.Second
	// MinKeyLen is the shortest HMAC key accepted, in bytes.
	MinKeyLen = 32
	// minServerMajor and minServerMinor: NATS server 2.14 or later
	// (ADR-0041 amendment 1, after Jepsen's analysis of 2.12.1).
	minServerMajor, minServerMinor = 2, 14
)

// Keys are the per-deployment HMAC keys. Records are written under Current;
// lookups also read what was written under Previous, the rotation grace
// window. Keep Previous for at least the plan TTL after a rotation.
type Keys struct{ Current, Previous []byte }

// LoadKeys reads the files "current" (required) and "previous" (optional)
// from dir, a mounted Secret. Each key holds at least MinKeyLen bytes once
// the ASCII white space around it is dropped (keyfile.Trim).
func LoadKeys(dir string) (Keys, error) {
	read := func(name string, required bool) ([]byte, error) {
		b, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- the operator-configured key directory
		if errors.Is(err, os.ErrNotExist) && !required {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("flow store key %s: %w", name, err)
		}
		k := keyfile.Trim(b)
		if len(k) < MinKeyLen {
			return nil, fmt.Errorf("flow store key %s: %d bytes, need at least %d", name, len(k), MinKeyLen)
		}
		return k, nil
	}
	cur, err := read("current", true)
	if err != nil {
		return Keys{}, err
	}
	prev, err := read("previous", false)
	return Keys{Current: cur, Previous: prev}, err
}

func (k Keys) all() [][]byte {
	if len(k.Previous) == 0 || bytes.Equal(k.Previous, k.Current) {
		return [][]byte{k.Current}
	}
	return [][]byte{k.Current, k.Previous}
}

// Config configures the stores.
type Config struct {
	URL       string // nats://host:4222, or tls://host:4222
	CredsFile string // NATS user credentials (JWT and NKey seed); optional
	CAFile    string // CA of the server certificate for tls://; optional
	// Bucket names the flow-state bucket; plans live in Bucket+"-plans",
	// A2A bindings in Bucket+"-a2a", reasoning items in
	// Bucket+"-reasoning", session features in Bucket+"-sessions" and the
	// rate limit of response playbooks in Bucket+"-playbooks" and
	// the policy rollback marks in Bucket+"-policy".
	Bucket   string
	Replicas int // JetStream replicas of each bucket (default 3)
	Keys     Keys
	// LabelTTL and PlanTTL are the core's label and plan TTLs. Each bucket's
	// TTL is its TTL plus two renewal slacks (ttl/40 each: one for the
	// counted session and agent expiries, one for clock skew between the
	// guards and NATS), so a key outlives its last write's expiry.
	LabelTTL, PlanTTL time.Duration
	// A2ATTL is the core's A2A binding TTL (ADR-0048). Zero keeps A2A
	// bindings out of the store (and creates no bucket for them);
	// MaxA2ABindings is the core's bound (default 100000), which sets how
	// many keys the binding index spans.
	A2ATTL         time.Duration
	MaxA2ABindings int
	// ReasoningTTL is the core's reasoning item TTL (ADR-0049). Zero keeps
	// reasoning items out of the store (and creates no bucket for them).
	// MaxReasoningItems and MaxReasoningPerKey are the core's bounds
	// (defaults app.DefaultReasoningMaxItems and
	// app.DefaultReasoningMaxPerKey), which set how many keys the counted
	// index spans.
	ReasoningTTL                          time.Duration
	MaxReasoningItems, MaxReasoningPerKey int
	// MaxBytes limits each bucket (0: the server's limits). A full bucket
	// refuses new records, which then fail closed; a full session bucket
	// drops its least recently written records instead.
	MaxBytes int64
	// SessionMaxPerAgent bounds the live session keys of one agent identity
	// in the session bucket, and apart from them its first-seen keys
	// (default app.DefaultSessionMaxPerAgent, held to what one index record
	// holds), so one identity cannot fill the bucket.
	SessionMaxPerAgent int
	// MaxSessions and MaxValues bound flow state as in the memory store.
	// MaxPlans is the core's plan bound (default 10000); it sets how many
	// keys the plan index spans. Every replica must use the same bounds.
	MaxSessions, MaxValues, MaxPlans int
	// Timeout bounds every store operation (default 1s).
	Timeout time.Duration
}

// Stores are the shared flow-state stores.
type Stores struct {
	Provenance *Provenance
	Plans      *Plans
	A2A        *A2ABindings    // nil without Config.A2ATTL
	Reasoning  *ReasoningItems // nil without Config.ReasoningTTL
	Sessions   *Sessions
	Seen       *SeenSessions
	Playbooks  *PlaybookRuns
	Policy     *PolicyMarks
	close      func()
}

// Close closes the NATS connection Open made.
func (s *Stores) Close() {
	if s != nil && s.close != nil {
		s.close()
	}
}

// Open connects to NATS and attaches the stores (Attach).
func Open(ctx context.Context, cfg Config) (*Stores, error) {
	if cfg.URL == "" {
		return nil, errors.New("flow store: no NATS URL")
	}
	// A server that goes away without closing its connections, such as a
	// pod deleted behind a Service address, is only noticed by the pings, and
	// every operation fails until then. The library's two minutes between
	// pings would be up to six minutes of refusals.
	opts := []nats.Option{nats.Name("cigua-guard"), nats.MaxReconnects(-1), nats.ReconnectWait(time.Second), nats.Timeout(5 * time.Second),
		nats.PingInterval(pingInterval), nats.MaxPingsOutstanding(maxPingsOut)}
	if cfg.CredsFile != "" {
		opts = append(opts, nats.UserCredentials(cfg.CredsFile))
	}
	if cfg.CAFile != "" {
		opts = append(opts, nats.RootCAs(cfg.CAFile))
	}
	nc, err := nats.Connect(cfg.URL, opts...)
	if err != nil {
		return nil, fmt.Errorf("flow store: connect: %w", err)
	}
	s, err := Attach(ctx, nc, cfg)
	if err != nil {
		nc.Close()
		return nil, err
	}
	s.close = nc.Close
	return s, nil
}

// Attach checks the server version, creates or updates the buckets on nc
// and returns the stores. Each call is one replica: it has its own memory of
// the write counters it saw.
func Attach(ctx context.Context, nc *nats.Conn, cfg Config) (*Stores, error) {
	if len(cfg.Keys.Current) < MinKeyLen {
		return nil, fmt.Errorf("flow store: the current HMAC key needs at least %d bytes", MinKeyLen)
	}
	if cfg.LabelTTL <= 0 || cfg.PlanTTL <= 0 {
		return nil, errors.New("flow store: label and plan TTLs must be set")
	}
	if v := nc.ConnectedServerVersion(); !serverAtLeast(v, minServerMajor, minServerMinor) {
		return nil, fmt.Errorf("flow store: NATS server %q; %d.%d or later is required (ADR-0041)", v, minServerMajor, minServerMinor)
	}
	bucket := cmp.Or(cfg.Bucket, DefaultBucket)
	replicas := cfg.Replicas
	if replicas <= 0 {
		replicas = DefaultReplicas
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	js, err := jetstream.New(nc)
	if err != nil {
		return nil, fmt.Errorf("flow store: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	flowKV, err := ensure(ctx, js, streamConfig(bucket, bucketTTL(cfg.LabelTTL), replicas, cfg.MaxBytes))
	if err != nil {
		return nil, err
	}
	planKV, err := ensure(ctx, js, streamConfig(bucket+"-plans", bucketTTL(cfg.PlanTTL), replicas, cfg.MaxBytes))
	if err != nil {
		return nil, err
	}
	sessionKV, err := ensure(ctx, js, sessionStreamConfig(bucket+"-sessions", replicas, cfg.MaxBytes))
	if err != nil {
		return nil, err
	}
	playbookKV, err := ensure(ctx, js, streamConfig(bucket+"-playbooks", bucketTTL(domain.MaxPlaybookWindow), replicas, cfg.MaxBytes))
	if err != nil {
		return nil, err
	}
	// Marks never expire and are never dropped to make room: no bucket TTL,
	// and a full bucket refuses writes.
	policyKV, err := ensure(ctx, js, streamConfig(bucket+"-policy", 0, replicas, cfg.MaxBytes))
	if err != nil {
		return nil, err
	}
	kv := func(b jetstream.KeyValue) *bucketKV {
		return &bucketKV{kv: b, js: js, subject: "$KV." + b.Bucket() + ".", timeout: timeout, keys: cfg.Keys}
	}
	sessions := kv(sessionKV)
	sessions.ownTTL = true
	// An agent's index holds a lease per key.
	perAgent := min(orInt(cfg.SessionMaxPerAgent, app.DefaultSessionMaxPerAgent), int((nc.MaxPayload()-1-tagLen)/16))
	maxSessions := orInt(cfg.MaxSessions, defaultMaxSessions)
	// A value set is one key: it must fit the server's message size.
	maxValues := min(orInt(cfg.MaxValues, defaultMaxValues), int((nc.MaxPayload()-labelHeader-tagLen)/hashLen))
	s := &Stores{
		Provenance: newProvenance(kv(flowKV), cfg.Keys, cfg.LabelTTL, maxSessions, maxValues),
		Plans:      newPlans(kv(planKV), cfg.Keys, cfg.PlanTTL, orInt(cfg.MaxPlans, defaultMaxPlans)),
		Sessions:   newSessions(sessions, cfg.Keys, newAgentLeases(sessions, cfg.Keys, "session-agent", perAgent)),
		Policy:     newPolicyMarks(kv(policyKV), cfg.Keys),
		Playbooks:  newPlaybookRuns(kv(playbookKV), cfg.Keys, nc.MaxPayload()),
		Seen:       &SeenSessions{b: sessions, keys: cfg.Keys, leases: newAgentLeases(sessions, cfg.Keys, "first-seen-agent", perAgent)},
	}
	if cfg.A2ATTL > 0 {
		a2aKV, err := ensure(ctx, js, streamConfig(bucket+"-a2a", bucketTTL(cfg.A2ATTL), replicas, cfg.MaxBytes))
		if err != nil {
			return nil, err
		}
		s.A2A = newA2ABindings(kv(a2aKV), cfg.Keys, cfg.A2ATTL, orInt(cfg.MaxA2ABindings, defaultMaxA2ABindings))
	}
	if cfg.ReasoningTTL > 0 {
		itemKV, err := ensure(ctx, js, streamConfig(bucket+"-reasoning", bucketTTL(cfg.ReasoningTTL), replicas, cfg.MaxBytes))
		if err != nil {
			return nil, err
		}
		// A key's items are one record: it must fit the server's message size.
		perRecord := int((nc.MaxPayload() - itemHeader - tagLen) / itemLen)
		// An agent's index holds an entry per key.
		agentEntries := int((nc.MaxPayload() - 1 - tagLen) / tallyLen)
		s.Reasoning = newReasoningItems(kv(itemKV), cfg.Keys, cfg.ReasoningTTL, orInt(cfg.MaxReasoningItems, app.DefaultReasoningMaxItems),
			orInt(cfg.MaxReasoningPerKey, app.DefaultReasoningMaxPerKey), perRecord, agentEntries)
	}
	return s, nil
}

// slack is the renewal slack for ttl: counted expiries are written ttl/40
// past what is needed, so a busy session or agent rewrites them at most
// once per slack instead of on every record.
func slack(ttl time.Duration) time.Duration { return ttl / 40 }

func bucketTTL(ttl time.Duration) time.Duration { return ttl + 2*slack(ttl) }

// streamConfig is a key-value bucket as nats.go creates one, with
// allow_direct off (ADR-0041 amendment 2) and file storage.
func streamConfig(bucket string, ttl time.Duration, replicas int, maxBytes int64) jetstream.StreamConfig {
	if maxBytes <= 0 {
		maxBytes = -1
	}
	return jetstream.StreamConfig{
		Name:              "KV_" + bucket,
		Description:       "Cigua flow state (ADR-0041)",
		Subjects:          []string{"$KV." + bucket + ".>"},
		MaxMsgsPerSubject: 1,
		MaxBytes:          maxBytes,
		MaxAge:            ttl,
		MaxMsgSize:        -1,
		MaxMsgs:           -1,
		MaxConsumers:      -1,
		Storage:           jetstream.FileStorage,
		Replicas:          replicas,
		AllowRollup:       true,
		DenyDelete:        true,
		Duplicates:        min(ttl, 2*time.Minute),
		AllowDirect:       false,
		Discard:           jetstream.DiscardNew,
	}
}

// sessionStreamConfig is the session-features bucket: no bucket TTL, since
// every record carries its own (a per-message TTL past the session's), so a
// profile's session TTL needs no bucket setting. Session assessment fails
// open, so a full bucket that refused writes would turn it off for every
// agent: this one drops its least recently written records instead, as the
// memory store evicts its least recently updated session.
func sessionStreamConfig(bucket string, replicas int, maxBytes int64) jetstream.StreamConfig {
	c := streamConfig(bucket, 0, replicas, maxBytes)
	c.Description = "Cigua session features (ADR-0036)"
	c.AllowMsgTTL = true
	c.Discard = jetstream.DiscardOld
	return c
}

func ensure(ctx context.Context, js jetstream.JetStream, c jetstream.StreamConfig) (jetstream.KeyValue, error) {
	for {
		actx, cancel := context.WithTimeout(ctx, askTimeout)
		kv, err := ensureOnce(actx, js, c)
		cancel()
		if err == nil || !notYet(err) {
			return kv, err
		}
		slog.Warn("flow store: NATS is not answering yet", "err", err)
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// notYet reports an error a NATS cluster gives while it is not ready.
func notYet(err error) bool {
	var api *jetstream.APIError
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, nats.ErrTimeout) || errors.Is(err, nats.ErrNoResponders) ||
		errors.Is(err, jetstream.ErrJetStreamNotEnabled) || errors.As(err, &api) && api.Code == 503
}

func ensureOnce(ctx context.Context, js jetstream.JetStream, c jetstream.StreamConfig) (jetstream.KeyValue, error) {
	bucket := strings.TrimPrefix(c.Name, "KV_")
	s, err := js.CreateOrUpdateStream(ctx, c)
	if err != nil {
		return nil, fmt.Errorf("flow store: bucket %s: %w", bucket, err)
	}
	if s.CachedInfo().Config.AllowDirect {
		return nil, fmt.Errorf("flow store: bucket %s has allow_direct on; reads must go to the leader (ADR-0041)", bucket)
	}
	kv, err := js.KeyValue(ctx, bucket)
	if err != nil {
		return nil, fmt.Errorf("flow store: bucket %s: %w", bucket, err)
	}
	return kv, nil
}

// serverAtLeast reports whether version ("2.15.3", "2.14.0-RC.1") is at
// least major.minor.
func serverAtLeast(version string, major, minor int) bool {
	parts := strings.SplitN(version, ".", 3)
	if len(parts) < 2 {
		return false
	}
	ma, err1 := strconv.Atoi(parts[0])
	mi, err2 := strconv.Atoi(strings.SplitN(parts[1], "-", 2)[0])
	if err1 != nil || err2 != nil {
		return false
	}
	return ma > major || ma == major && mi >= minor
}

func orInt(v, d int) int {
	if v <= 0 {
		return d
	}
	return v
}

// mac is HMAC-SHA256 under k of the length-prefixed parts.
func mac(k []byte, parts ...string) []byte {
	m := hmac.New(sha256.New, k)
	var n [binary.MaxVarintLen64]byte
	for _, p := range parts {
		m.Write(n[:binary.PutUvarint(n[:], uint64(len(p)))])
		m.Write([]byte(p))
	}
	return m.Sum(nil)
}

// keyID is a key-value key part: the first 16 bytes of mac, in hex.
func keyID(sum []byte) string { return hex.EncodeToString(sum[:16]) }

// subkey is AES-256 under a key derived from the HMAC key k for one use
// (purpose), so the HMAC key itself never encrypts. The stores encrypt with
// it what they must read back: A2A binding owners (ownerAEAD) and session
// turn hashes.
func subkey(k []byte, purpose string) cipher.Block {
	c, err := aes.NewCipher(mac(k, purpose))
	if err != nil {
		panic(err) // mac is 32 bytes, an AES-256 key: unreachable
	}
	return c
}

// leaseID is an index entry id: the first 8 bytes of mac.
func leaseID(sum []byte) [8]byte {
	var id [8]byte
	copy(id[:], sum)
	return id
}

// bucketKV is one key-value bucket. Values are sealed: a MAC over the key
// name and the value, under the current key, verified under any key.
type bucketKV struct {
	kv      jetstream.KeyValue
	js      jetstream.JetStream
	subject string // "$KV.<bucket>.": a key's subject is subject+key
	timeout time.Duration
	keys    Keys
	// ownTTL: the bucket has no bucket TTL, so every record carries its
	// own (the session bucket); reserve writes its index with one.
	ownTTL bool
	queues keyQueues
}

// tagLen is the length of a record's MAC.
const tagLen = 16

func tag(k []byte, key string, val []byte) []byte {
	m := hmac.New(sha256.New, k)
	m.Write([]byte("record\x00" + key + "\x00"))
	m.Write(val)
	return m.Sum(nil)[:tagLen]
}

func (b *bucketKV) seal(key string, val []byte) []byte {
	return append(val[:len(val):len(val)], tag(b.keys.Current, key, val)...)
}

func (b *bucketKV) open(key string, sealed []byte) ([]byte, error) {
	if len(sealed) < tagLen {
		return nil, fmt.Errorf("%w (key %s)", ErrTampered, key)
	}
	val, t := sealed[:len(sealed)-tagLen], sealed[len(sealed)-tagLen:]
	for _, k := range b.keys.all() {
		if hmac.Equal(t, tag(k, key, val)) {
			return val, nil
		}
	}
	return nil, fmt.Errorf("%w (key %s)", ErrTampered, key)
}

// maxRetries bounds compare-and-swap retries on one key.
const maxRetries = 32

// get returns key's value and revision; ok is false when the key is absent.
// A record that verifies under no key returns ErrTampered with its revision.
func (b *bucketKV) get(ctx context.Context, key string) (val []byte, rev uint64, ok bool, err error) {
	e, err := b.kv.Get(ctx, key)
	if errors.Is(err, jetstream.ErrKeyNotFound) {
		return nil, 0, false, nil
	}
	if err != nil {
		return nil, 0, false, err
	}
	val, err = b.open(key, e.Value())
	return val, e.Revision(), err == nil, err
}

type got struct {
	val []byte
	ok  bool
	err error
}

// getAll reads keys concurrently.
func (b *bucketKV) getAll(ctx context.Context, keys []string) []got {
	out := make([]got, len(keys))
	var wg sync.WaitGroup
	for i, k := range keys {
		wg.Go(func() {
			v, _, ok, err := b.get(ctx, k)
			out[i] = got{val: v, ok: ok, err: err}
		})
	}
	wg.Wait()
	return out
}

// put writes val under key with compare-and-swap on rev (create when !ok).
// conflict reports a concurrent write: read again and retry.
func (b *bucketKV) put(ctx context.Context, key string, val []byte, rev uint64, ok bool) (conflict bool, err error) {
	val = b.seal(key, val)
	if ok {
		_, err = b.kv.Update(ctx, key, val, rev)
	} else {
		_, err = b.kv.Create(ctx, key, val)
	}
	return casConflict(err), unlessConflict(err)
}

// putTTL is put with a per-message TTL (the bucket allows them): NATS removes
// the record ttl after this write. present says a record is there, valid or
// not, so rev is the revision to replace.
func (b *bucketKV) putTTL(ctx context.Context, key string, val []byte, rev uint64, present bool, ttl time.Duration) (conflict bool, err error) {
	val = b.seal(key, val)
	if present {
		_, err = b.js.PublishMsg(ctx, &nats.Msg{Subject: b.subject + key, Data: val},
			jetstream.WithExpectLastSequencePerSubject(rev), jetstream.WithMsgTTL(ttl))
	} else {
		_, err = b.kv.Create(ctx, key, val, jetstream.KeyTTL(ttl))
	}
	return casConflict(err), unlessConflict(err)
}

// casConflict reports a compare-and-swap that lost to a concurrent write. A
// replicated stream reports it with another code (10164) than one replica.
func casConflict(err error) bool {
	var apiErr *jetstream.APIError
	return errors.Is(err, jetstream.ErrKeyRevisionMismatch) || errors.Is(err, jetstream.ErrKeyExists) ||
		errors.As(err, &apiErr) && (apiErr.ErrorCode == jetstream.JSErrCodeStreamWrongLastSequence ||
			apiErr.ErrorCode == jetstream.JSErrCodeStreamWrongLastSequenceConstant)
}

func unlessConflict(err error) error {
	if casConflict(err) {
		return nil
	}
	return err
}

// update applies fn to key's current value (nil and false when absent) and
// writes what fn returns with compare-and-swap on the revision read, so a
// concurrent write from another replica is merged, never overwritten. fn may
// run more than once; a nil value writes nothing. Updates of one key made at
// once share a read and a write (commit).
func (b *bucketKV) update(ctx context.Context, key string, fn func(cur []byte, ok bool) ([]byte, error)) error {
	return b.updateUntil(ctx, key, 0, func(cur []byte, ok bool) ([]byte, int64, error) {
		next, err := fn(cur, ok)
		return next, 0, err
	})
}

// updateUntil is update for a record that fn says is needed until a time
// (Unix nanoseconds; 0: as long as the bucket keeps it): NATS removes it
// then, a per-message TTL from now.
func (b *bucketKV) updateUntil(ctx context.Context, key string, now int64, fn func(cur []byte, ok bool) ([]byte, int64, error)) error {
	return b.submit(ctx, key, &change{apply: fn, now: now})
}
