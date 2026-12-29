package jetstream

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	natsjs "github.com/nats-io/nats.go/jetstream"

	"github.com/ayege/cigua/adapters/outbound/flowstore/flowstoretest"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// One embedded NATS server (JetStream, file storage) for the package.
var natsURL string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "cigua-nats-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	s, err := server.NewServer(&server.Options{Host: "127.0.0.1", Port: -1, JetStream: true, StoreDir: dir, NoLog: true, NoSigs: true})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	s.Start()
	if !s.ReadyForConnections(10 * time.Second) {
		fmt.Fprintln(os.Stderr, "nats server did not start")
		os.Exit(1)
	}
	natsURL = s.ClientURL()
	code := m.Run()
	s.Shutdown()
	s.WaitForShutdown()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

var (
	key1 = bytes.Repeat([]byte{1}, 32)
	key2 = bytes.Repeat([]byte{2}, 32)
	seq  atomic.Int64
	t0   = time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
)

func freshBucket() string { return fmt.Sprintf("t%d", seq.Add(1)) }

func connect(t *testing.T) *nats.Conn {
	t.Helper()
	nc, err := nats.Connect(natsURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	return nc
}

// attach attaches one guard replica's stores, with one copy of each bucket,
// the default label TTL and an 8-hour plan TTL.
func attach(t *testing.T, cfg Config) *Stores {
	t.Helper()
	cfg.Replicas, cfg.LabelTTL, cfg.PlanTTL = 1, 30*time.Minute, 8*time.Hour
	s, err := Attach(context.Background(), connect(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// replica attaches one guard replica's stores to bucket.
func replica(t *testing.T, bucket string, keys Keys, maxSessions, maxValues, maxPlans int) *Stores {
	t.Helper()
	return attach(t, Config{Bucket: bucket, Keys: keys, MaxSessions: maxSessions, MaxValues: maxValues, MaxPlans: maxPlans})
}

// a2aTTL is the A2A binding TTL of a2aReplica.
const a2aTTL = 24 * time.Hour

// a2aReplica attaches one guard replica's A2A binding store to bucket.
func a2aReplica(t *testing.T, bucket string, keys Keys, maxBindings int) *A2ABindings {
	t.Helper()
	return attach(t, Config{Bucket: bucket, Keys: keys, A2ATTL: a2aTTL, MaxA2ABindings: maxBindings}).A2A
}

func TestProvenanceContract(t *testing.T) {
	flowstoretest.Provenance(t, func(maxSessions, maxValues int) ports.ProvenanceStore {
		return replica(t, freshBucket(), Keys{Current: key1}, maxSessions, maxValues, 0).Provenance
	})
}

func TestPlansContract(t *testing.T) {
	flowstoretest.Plans(t, func() ports.PlanStore {
		return replica(t, freshBucket(), Keys{Current: key1}, 0, 0, 3).Plans
	})
}

func TestA2ABindingsContract(t *testing.T) {
	flowstoretest.A2ABindings(t, func() ports.A2ABindingStore {
		return a2aReplica(t, freshBucket(), Keys{Current: key1}, 3)
	})
}

var task = domain.A2ARef{Kind: domain.A2ATask, ID: "task-1"}

func binding(agent string, at time.Time) domain.A2ABinding {
	return domain.A2ABinding{Ref: task, Agent: agent, Session: "s-" + agent, Created: at, ExpiresAt: at.Add(time.Hour)}
}

// Replicas share A2A bindings. Identities that bind one task at once
// through two replicas get one owner, and each replica sees it.
func TestA2ABindingsShared(t *testing.T) {
	ctx := context.Background()
	bucket := freshBucket()
	stores := []*A2ABindings{a2aReplica(t, bucket, Keys{Current: key1}, 0), a2aReplica(t, bucket, Keys{Current: key1}, 0)}
	const callers = 8
	owners := make([]string, callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Go(func() {
			got, err := stores[i%2].Bind(ctx, binding(fmt.Sprintf("spiffe://x/%d", i), t0), t0, ports.A2ABindingLimits{})
			if err != nil {
				t.Error(err)
			}
			owners[i] = got.Agent
		})
	}
	wg.Wait()
	for i, o := range owners {
		if o != owners[0] {
			t.Fatalf("caller %d sees owner %q, caller 0 %q", i, o, owners[0])
		}
	}
	for i, s := range stores {
		if b, ok, err := s.Get(ctx, task, t0.Add(time.Minute)); err != nil || !ok || b.Agent != owners[0] || b.Session != "s-"+owners[0] {
			t.Fatalf("replica %d: %+v %v %v", i, b, ok, err)
		}
	}
}

func vh(i int) domain.ValueHash { return domain.ValueHash{byte(i >> 8), byte(i), 0xAA} }

var sess = domain.ProvenanceKey{Agent: "spiffe://x/a", Session: "s1"}

// Two replicas record into one session at once: compare-and-swap merges
// every record, none overwrites another.
func TestConcurrentRecordsUnion(t *testing.T) {
	bucket := freshBucket()
	a := replica(t, bucket, Keys{Current: key1}, 0, 0, 0).Provenance
	b := replica(t, bucket, Keys{Current: key1}, 0, 0, 0).Provenance
	ctx := context.Background()
	const writers, each = 8, 10
	var wg sync.WaitGroup
	errs := make(chan error, writers*each)
	for w := range writers {
		store := a
		if w%2 == 1 {
			store = b
		}
		wg.Go(func() {
			for i := range each {
				rec := domain.ProvenanceRecord{Label: domain.LabelUntrusted, Values: []domain.ValueHash{vh(w*each + i)}}
				if err := store.Record(ctx, sess, rec, t0, 30*time.Minute); err != nil {
					errs <- err
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	var all []domain.ValueHash
	for i := range writers * each {
		all = append(all, vh(i))
	}
	for name, s := range map[string]*Provenance{"a": a, "b": b} {
		v, err := s.Lookup(ctx, sess, all, t0)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(v.Labels) != len(all) || v.Saturated != 0 {
			t.Fatalf("replica %s sees %d of %d values (saturated %b)", name, len(v.Labels), len(all), v.Saturated)
		}
	}
}

func rawKV(t *testing.T, bucket string) natsjs.KeyValue {
	t.Helper()
	js, err := natsjs.New(connect(t))
	if err != nil {
		t.Fatal(err)
	}
	kv, err := js.KeyValue(context.Background(), bucket)
	if err != nil {
		t.Fatal(err)
	}
	return kv
}

func untrustedKey(k []byte, key domain.ProvenanceKey) string {
	return labelKey(keyID(mac(k, "session", key.Agent, key.Session)), 0)
}

// Amendment 3: a record this replica wrote that is gone, or older than it
// wrote it, while still live is lost state, and Lookup fails closed. Another
// replica that never saw it reads an empty session; once the state would
// have expired, the session reads normally again.
func TestMissingRecordFailsClosed(t *testing.T) {
	ctx := context.Background()
	ttl := 30 * time.Minute
	rec := func(s *Provenance, at time.Time, hs ...domain.ValueHash) {
		t.Helper()
		if err := s.Record(ctx, sess, domain.ProvenanceRecord{Label: domain.LabelUntrusted, Values: hs}, at, ttl); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("a deleted record", func(t *testing.T) {
		bucket := freshBucket()
		a := replica(t, bucket, Keys{Current: key1}, 0, 0, 0).Provenance
		b := replica(t, bucket, Keys{Current: key1}, 0, 0, 0).Provenance
		rec(a, t0, vh(1))
		if err := rawKV(t, bucket).Delete(ctx, untrustedKey(key1, sess)); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Lookup(ctx, sess, []domain.ValueHash{vh(1)}, t0.Add(time.Minute)); !errors.Is(err, ErrStateLost) {
			t.Fatalf("the writer must fail closed, got %v", err)
		}
		if v, err := b.Lookup(ctx, sess, nil, t0.Add(time.Minute)); err != nil || v.Live&domain.LabelUntrusted != 0 {
			t.Fatalf("a replica that never saw the record: %+v %v", v, err)
		}
		// Recording again does not hide the loss until the lost state expires.
		rec(a, t0.Add(2*time.Minute), vh(2))
		if _, err := a.Lookup(ctx, sess, nil, t0.Add(3*time.Minute)); !errors.Is(err, ErrStateLost) {
			t.Fatalf("a new record hid the loss: %v", err)
		}
		if _, err := a.Lookup(ctx, sess, nil, t0.Add(31*time.Minute)); err != nil {
			t.Fatalf("after the lost state's expiry: %v", err)
		}
	})
	t.Run("an older record", func(t *testing.T) {
		bucket := freshBucket()
		a := replica(t, bucket, Keys{Current: key1}, 0, 0, 0).Provenance
		kv := rawKV(t, bucket)
		rec(a, t0, vh(1))
		old, err := kv.Get(ctx, untrustedKey(key1, sess))
		if err != nil {
			t.Fatal(err)
		}
		rec(a, t0, vh(2))
		if _, err := kv.Put(ctx, untrustedKey(key1, sess), old.Value()); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Lookup(ctx, sess, nil, t0.Add(time.Minute)); !errors.Is(err, ErrStateLost) {
			t.Fatalf("a record with fewer writes must fail closed, got %v", err)
		}
	})
	t.Run("a reader remembers what it read", func(t *testing.T) {
		bucket := freshBucket()
		a := replica(t, bucket, Keys{Current: key1}, 0, 0, 0).Provenance
		b := replica(t, bucket, Keys{Current: key1}, 0, 0, 0).Provenance
		rec(a, t0, vh(1))
		if _, err := b.Lookup(ctx, sess, nil, t0); err != nil {
			t.Fatal(err)
		}
		if err := rawKV(t, bucket).Delete(ctx, untrustedKey(key1, sess)); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Lookup(ctx, sess, nil, t0.Add(time.Minute)); !errors.Is(err, ErrStateLost) {
			t.Fatalf("a replica that read the record must fail closed, got %v", err)
		}
	})
	t.Run("a lost plan", func(t *testing.T) {
		bucket := freshBucket()
		a := replica(t, bucket, Keys{Current: key1}, 0, 0, 0).Plans
		p := domain.Plan{Agent: sess.Agent, Session: sess.Session, Tools: []string{"x/y"}, Submitted: t0, ExpiresAt: t0.Add(time.Hour)}
		if _, err := a.Create(ctx, p, t0, ports.PlanLimits{}); err != nil {
			t.Fatal(err)
		}
		pk, _ := planKey(key1, p.Agent, p.Session)
		if err := rawKV(t, bucket+"-plans").Delete(ctx, pk); err != nil {
			t.Fatal(err)
		}
		if _, _, err := a.Get(ctx, p.Agent, p.Session, t0.Add(time.Minute)); !errors.Is(err, ErrStateLost) {
			t.Fatalf("Get of a lost plan: %v", err)
		}
		// A hijacked agent cannot submit a wider plan in its place.
		wide := p
		wide.Tools = []string{"*"}
		if _, err := a.Create(ctx, wide, t0.Add(time.Minute), ports.PlanLimits{}); !errors.Is(err, ErrStateLost) {
			t.Fatalf("Create over a lost plan: %v", err)
		}
	})
	t.Run("a lost A2A binding", func(t *testing.T) {
		bucket := freshBucket()
		a := a2aReplica(t, bucket, Keys{Current: key1}, 0)
		if _, err := a.Bind(ctx, binding("alice", t0), t0, ports.A2ABindingLimits{}); err != nil {
			t.Fatal(err)
		}
		bk, _ := a2aKey(key1, task)
		if err := rawKV(t, bucket+"-a2a").Delete(ctx, bk); err != nil {
			t.Fatal(err)
		}
		if _, _, err := a.Get(ctx, task, t0.Add(time.Minute)); !errors.Is(err, ErrStateLost) {
			t.Fatalf("Get of a lost binding: %v", err)
		}
		// Another identity cannot take the task in its place.
		if _, err := a.Bind(ctx, binding("mallory", t0.Add(time.Minute)), t0.Add(time.Minute), ports.A2ABindingLimits{}); !errors.Is(err, ErrStateLost) {
			t.Fatalf("Bind over a lost binding: %v", err)
		}
	})
	t.Run("lost reasoning items", func(t *testing.T) {
		// The check cannot be made, so the profile's action applies
		// (ADR-0049 decision 5) instead of reading every item as unknown.
		bucket := freshBucket()
		a := reasoningReplica(t, bucket, Keys{Current: key1}, 0)
		if err := a.Record(ctx, conv, []domain.ValueHash{vh(1)}, t0, time.Hour, ports.ReasoningItemLimits{}); err != nil {
			t.Fatal(err)
		}
		ik, _ := itemKey(key1, conv)
		if err := rawKV(t, bucket+"-reasoning").Delete(ctx, ik); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Known(ctx, conv, []domain.ValueHash{vh(1)}, t0.Add(time.Minute)); !errors.Is(err, ErrStateLost) {
			t.Fatalf("Known over lost items: %v", err)
		}
	})
}

// During a key rotation, state written under the previous key is still
// found; new records go under the current key.
func TestKeyRotation(t *testing.T) {
	ctx := context.Background()
	bucket := freshBucket()
	before := replica(t, bucket, Keys{Current: key1}, 0, 0, 0)
	during := replica(t, bucket, Keys{Current: key2, Previous: key1}, 0, 0, 0)
	after := replica(t, bucket, Keys{Current: key2}, 0, 0, 0)
	if err := before.Provenance.Record(ctx, sess, domain.ProvenanceRecord{Label: domain.LabelUntrusted, Values: []domain.ValueHash{vh(1)}}, t0, 30*time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := during.Provenance.Record(ctx, sess, domain.ProvenanceRecord{Label: domain.LabelExplains, Values: []domain.ValueHash{vh(2)}}, t0, 30*time.Minute); err != nil {
		t.Fatal(err)
	}
	v, err := during.Provenance.Lookup(ctx, sess, []domain.ValueHash{vh(1), vh(2)}, t0)
	if err != nil || v.Labels[vh(1)] != domain.LabelUntrusted || v.Labels[vh(2)] != domain.LabelExplains || v.AgentLive != domain.LabelUntrusted|domain.LabelExplains {
		t.Fatalf("during the grace window: %+v %v", v, err)
	}
	if v, err := after.Provenance.Lookup(ctx, sess, []domain.ValueHash{vh(1), vh(2)}, t0); err != nil || v.Labels[vh(1)] != 0 || v.Labels[vh(2)] != domain.LabelExplains {
		t.Fatalf("after the grace window only the current key counts: %+v %v", v, err)
	}
	p := domain.Plan{Agent: sess.Agent, Session: sess.Session, Tools: []string{"x/y"}, Submitted: t0, ExpiresAt: t0.Add(time.Hour)}
	if _, err := before.Plans.Create(ctx, p, t0, ports.PlanLimits{}); err != nil {
		t.Fatal(err)
	}
	wide := p
	wide.Tools = []string{"*"}
	if got, err := during.Plans.Create(ctx, wide, t0, ports.PlanLimits{}); !errors.Is(err, ports.ErrExists) || got.Tools[0] != "x/y" {
		t.Fatalf("a plan under the previous key must hold the session: %+v %v", got, err)
	}
	if got, ok, err := during.Plans.Get(ctx, p.Agent, p.Session, t0); err != nil || !ok || got.Tools[0] != "x/y" {
		t.Fatalf("Get during the grace window: %+v %v %v", got, ok, err)
	}
}

// A binding under the previous key holds its task during the grace window,
// and its owner's use moves it to the current key.
func TestA2AKeyRotation(t *testing.T) {
	ctx := context.Background()
	bucket := freshBucket()
	before := a2aReplica(t, bucket, Keys{Current: key1}, 0)
	during := a2aReplica(t, bucket, Keys{Current: key2, Previous: key1}, 0)
	after := a2aReplica(t, bucket, Keys{Current: key2}, 0)
	if _, err := before.Bind(ctx, binding("alice", t0), t0, ports.A2ABindingLimits{}); err != nil {
		t.Fatal(err)
	}
	at := t0.Add(time.Minute)
	if got, err := during.Bind(ctx, binding("mallory", at), at, ports.A2ABindingLimits{}); err != nil || got.Agent != "alice" {
		t.Fatalf("a binding under the previous key must hold the task: %+v %v", got, err)
	}
	if _, ok, _ := after.Get(ctx, task, at); ok {
		t.Fatal("after the grace window only the current key counts")
	}
	got, err := during.Bind(ctx, binding("alice", at), at, ports.A2ABindingLimits{})
	if err != nil || got.Agent != "alice" || got.Session != "s-alice" || !got.Created.Equal(t0) || !got.ExpiresAt.Equal(at.Add(time.Hour)) {
		t.Fatalf("the owner's use: %+v %v", got, err)
	}
	if b, ok, err := after.Get(ctx, task, at); err != nil || !ok || b.Agent != "alice" || !b.Created.Equal(t0) {
		t.Fatalf("the owner's use must move the binding to the current key: %+v %v %v", b, ok, err)
	}
}

// SEC-08: the buckets hold no agent or session id, no A2A id, no model and
// no core hash.
func TestStoredDataIsKeyed(t *testing.T) {
	ctx := context.Background()
	bucket := freshBucket()
	s := attach(t, Config{Bucket: bucket, Keys: Keys{Current: key1}, A2ATTL: a2aTTL, ReasoningTTL: reasoningTTL})
	core := vh(7)
	// A session id long enough that no random ciphertext holds it by chance
	// (a binding's owner is encrypted with a random nonce).
	key := domain.ProvenanceKey{Agent: sess.Agent, Session: "session-0001"}
	if err := s.Provenance.Record(ctx, key, domain.ProvenanceRecord{Label: domain.LabelUntrusted, Values: []domain.ValueHash{core}}, t0, 30*time.Minute); err != nil {
		t.Fatal(err)
	}
	b := domain.A2ABinding{Ref: task, Agent: key.Agent, Session: key.Session, Created: t0, ExpiresAt: t0.Add(time.Hour)}
	if _, err := s.A2A.Bind(ctx, b, t0, ports.A2ABindingLimits{}); err != nil {
		t.Fatal(err)
	}
	model := "model-0001"
	if err := s.Reasoning.Record(ctx, domain.ReasoningKey{Agent: key.Agent, Session: key.Session, Model: model}, []domain.ValueHash{core}, t0, time.Hour, ports.ReasoningItemLimits{}); err != nil {
		t.Fatal(err)
	}
	// label set, session index, agent key; binding, owner index, shard;
	// item set, counted shard
	for name, want := range map[string]int{bucket: 3, bucket + "-a2a": 3, bucket + "-reasoning": 2} {
		kv := rawKV(t, name)
		lister, err := kv.ListKeys(ctx)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for k := range lister.Keys() {
			n++
			e, err := kv.Get(ctx, k)
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range [][]byte{[]byte(key.Agent), []byte(key.Session), []byte(task.ID), []byte(model), core[:3]} {
				if bytes.Contains([]byte(k), secret) || bytes.Contains(e.Value(), secret) {
					t.Fatalf("%s: key %s holds %q", name, k, secret)
				}
			}
		}
		if n != want {
			t.Fatalf("%s: want %d keys, got %d", name, want, n)
		}
	}
}

// ADR-0041 amendments 1 and 2: file storage, the configured replicas,
// allow_direct off, and each bucket's TTL past its label or plan TTL.
func TestBucketConfig(t *testing.T) {
	ctx := context.Background()
	bucket := freshBucket()
	attach(t, Config{Bucket: bucket, Keys: Keys{Current: key1}, A2ATTL: a2aTTL, ReasoningTTL: reasoningTTL})
	js, err := natsjs.New(connect(t))
	if err != nil {
		t.Fatal(err)
	}
	for name, ttl := range map[string]time.Duration{bucket: 30 * time.Minute, bucket + "-plans": 8 * time.Hour, bucket + "-a2a": a2aTTL, bucket + "-reasoning": reasoningTTL} {
		st, err := js.Stream(ctx, "KV_"+name)
		if err != nil {
			t.Fatal(err)
		}
		c := st.CachedInfo().Config
		if c.AllowDirect || c.Storage != natsjs.FileStorage || c.Replicas != 1 || c.MaxAge != ttl+2*slack(ttl) || c.MaxMsgsPerSubject != 1 {
			t.Fatalf("%s: %+v", name, c)
		}
	}
	// Attaching again (another replica, a restart) keeps the bucket.
	replica(t, bucket, Keys{Current: key1}, 0, 0, 0)
	// Without an A2A or reasoning TTL there is no A2A or reasoning bucket.
	other := freshBucket()
	if s := replica(t, other, Keys{Current: key1}, 0, 0, 0); s.A2A != nil || s.Reasoning != nil {
		t.Fatal("an A2A or reasoning store without its TTL")
	}
	for _, suffix := range []string{"-a2a", "-reasoning"} {
		if _, err := js.Stream(ctx, "KV_"+other+suffix); !errors.Is(err, natsjs.ErrStreamNotFound) {
			t.Fatalf("a %s bucket without its TTL: %v", suffix, err)
		}
	}
}

func TestRecordTTLPastTheBucket(t *testing.T) {
	s := attach(t, Config{Bucket: freshBucket(), Keys: Keys{Current: key1}, ReasoningTTL: reasoningTTL})
	err := s.Provenance.Record(context.Background(), sess, domain.ProvenanceRecord{Label: domain.LabelUntrusted}, t0, time.Hour)
	if err == nil {
		t.Fatal("a label TTL past the bucket's must be refused")
	}
	if err := s.Reasoning.Record(context.Background(), conv, []domain.ValueHash{vh(1)}, t0, 2*reasoningTTL, ports.ReasoningItemLimits{}); err == nil {
		t.Fatal("a reasoning item TTL past the bucket's must be refused")
	}
}

func TestServerVersion(t *testing.T) {
	for v, want := range map[string]bool{"2.14.0": true, "2.15.3": true, "2.14.1-RC.2": true, "3.0.0": true,
		"2.12.1": false, "2.13.9": false, "1.99.0": false, "": false, "x.y": false} {
		if got := serverAtLeast(v, 2, 14); got != want {
			t.Errorf("%q: %v, want %v", v, got, want)
		}
	}
}

func TestLoadKeys(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadKeys(dir); err == nil {
		t.Fatal("a missing current key must be refused")
	}
	write := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("current", []byte("short\n"))
	if _, err := LoadKeys(dir); err == nil {
		t.Fatal("a short key must be refused")
	}
	write("current", append(bytes.Repeat([]byte("k"), 32), '\n'))
	k, err := LoadKeys(dir)
	if err != nil || len(k.Current) != 32 || k.Previous != nil {
		t.Fatalf("%v %v", k, err)
	}
	write("previous", bytes.Repeat([]byte("p"), 40))
	if k, err := LoadKeys(dir); err != nil || len(k.Previous) != 40 || len(k.all()) != 2 {
		t.Fatalf("%v %v", k, err)
	}
}

// A key file loses only the ASCII white space around it, as a session
// key file does. Other white space, such as U+00A0 or U+0085, is key
// material, so a key never comes out shorter than its bytes.
func TestLoadKeysTrimsASCIIWhiteSpaceOnly(t *testing.T) {
	k32 := bytes.Repeat([]byte("k"), 32)
	for _, tc := range []struct {
		name string
		file []byte
		want []byte
	}{
		{"trailing newline", append(slices.Clone(k32), '\n'), k32},
		{"ASCII white space", append([]byte(" \t\r\n\v\f"), append(slices.Clone(k32), " \r\n"...)...), k32},
		{"no-break space kept", append([]byte("\u00a0"), append(slices.Clone(k32), "\u00a0"...)...),
			append([]byte("\u00a0"), append(slices.Clone(k32), "\u00a0"...)...)},
		{"next line kept", append(slices.Clone(k32), "\u0085\n"...), append(slices.Clone(k32), "\u0085"...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "current"), tc.file, 0o600); err != nil {
				t.Fatal(err)
			}
			k, err := LoadKeys(dir)
			if err != nil || !bytes.Equal(k.Current, tc.want) {
				t.Fatalf("key %q %v, want %q", k.Current, err, tc.want)
			}
		})
	}
}

// A record written without the deployment's key (a NATS user that can write
// the bucket) fails closed instead of replacing the session's state.
func TestTamperedRecordFailsClosed(t *testing.T) {
	ctx := context.Background()
	bucket := freshBucket()
	s := replica(t, bucket, Keys{Current: key1}, 0, 0, 0)
	if err := s.Provenance.Record(ctx, sess, domain.ProvenanceRecord{Label: domain.LabelUntrusted, Values: []domain.ValueHash{vh(1)}}, t0, 30*time.Minute); err != nil {
		t.Fatal(err)
	}
	empty := labelSet{expires: t0.Add(time.Hour).UnixNano(), writes: 99}.encode()
	forged := append(empty, tag(key2, untrustedKey(key1, sess), empty)...)
	if _, err := rawKV(t, bucket).Put(ctx, untrustedKey(key1, sess), forged); err != nil {
		t.Fatal(err)
	}
	fresh := replica(t, bucket, Keys{Current: key1}, 0, 0, 0)
	if _, err := fresh.Provenance.Lookup(ctx, sess, nil, t0); !errors.Is(err, ErrTampered) {
		t.Fatalf("a forged record must fail closed, got %v", err)
	}
}

// Every replica reads the creation time the first one wrote, whichever of
// them the owner's later uses reach: a delegate's time (AgentPolicy
// a2a.delegateTTL) does not start again behind another replica.
func TestA2ACreationTimeIsShared(t *testing.T) {
	ctx := context.Background()
	bucket := freshBucket()
	one, two := a2aReplica(t, bucket, Keys{Current: key1}, 0), a2aReplica(t, bucket, Keys{Current: key1}, 0)
	if _, err := one.Bind(ctx, binding("alice", t0), t0, ports.A2ABindingLimits{}); err != nil {
		t.Fatal(err)
	}
	for i, r := range []*A2ABindings{two, one, two} {
		at := t0.Add(time.Duration(i+1) * time.Minute)
		if b, err := r.Bind(ctx, binding("alice", at), at, ports.A2ABindingLimits{}); err != nil || !b.Created.Equal(t0) {
			t.Fatalf("renewal %d: %+v %v", i, b, err)
		}
		for _, get := range []*A2ABindings{one, two} {
			if b, ok, err := get.Get(ctx, task, at); err != nil || !ok || !b.Created.Equal(t0) || !b.ExpiresAt.Equal(at.Add(time.Hour)) {
				t.Fatalf("after renewal %d: %+v %v %v", i, b, ok, err)
			}
		}
	}
}

// An owner that keeps using a binding renews it, and the counted indexes,
// which hold one entry per binding of the owner, are not rewritten at every
// use: they are written one renewal slack ahead. A renewed binding still
// counts until it expires, and makes room one slack later at the latest.
func TestA2ARenewalWritesTheIndexOncePerSlack(t *testing.T) {
	ctx := context.Background()
	bucket := freshBucket()
	s := a2aReplica(t, bucket, Keys{Current: key1}, 3)
	other := a2aReplica(t, bucket, Keys{Current: key1}, 3)
	lim := ports.A2ABindingLimits{Max: 3, PerAgent: 1}
	bind := func(s *A2ABindings, id string, at time.Time) error {
		_, err := s.Bind(ctx, domain.A2ABinding{Ref: domain.A2ARef{Kind: domain.A2ATask, ID: id}, Agent: "a", Created: at, ExpiresAt: at.Add(a2aTTL)}, at, lim)
		return err
	}
	stream, err := s.b.js.Stream(ctx, "KV_"+bucket+"-a2a")
	if err != nil {
		t.Fatal(err)
	}
	writes := func() uint64 {
		t.Helper()
		info, err := stream.Info(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return info.State.LastSeq
	}
	if err := bind(s, "task", t0); err != nil {
		t.Fatal(err)
	}
	before := writes()
	var last time.Time
	for i := 1; i <= 10; i++ {
		last = t0.Add(time.Duration(i) * time.Minute)
		r := s
		if i%2 == 0 {
			r = other // a replica that has not counted it reads, and writes nothing
		}
		if err := bind(r, "task", last); err != nil {
			t.Fatal(err)
		}
	}
	// Ten writes of the binding, and one of each index.
	if got := writes() - before; got != 12 {
		t.Errorf("10 renewals within one slack made %d writes, want 12", got)
	}
	// Past the slack the indexes are written again.
	later := last.Add(slack(a2aTTL) + time.Minute)
	before = writes()
	if err := bind(s, "task", later); err != nil {
		t.Fatal(err)
	}
	if got := writes() - before; got != 3 {
		t.Errorf("a renewal past the slack made %d writes, want 3", got)
	}
	exp := later.Add(a2aTTL)
	if err := bind(other, "second", exp.Add(-time.Second)); !errors.Is(err, ports.ErrLimit) {
		t.Errorf("a renewed binding that is still live must count: %v", err)
	}
	if err := bind(other, "second", exp.Add(slack(a2aTTL)+time.Second)); err != nil {
		t.Errorf("an expired binding did not make room: %v", err)
	}
}

// One session under load: an agent that sends no session id has one, and
// every request it makes records into it. All records are kept and none
// fails, and a replica writes the key once for the records that waited on
// it, not once per record.
func TestBusySessionRecords(t *testing.T) {
	bucket := freshBucket()
	a := replica(t, bucket, Keys{Current: key1}, 0, 0, 0).Provenance
	b := replica(t, bucket, Keys{Current: key1}, 0, 0, 0).Provenance
	ctx := context.Background()
	const writers, each = 64, 10
	var wg sync.WaitGroup
	errs := make(chan error, writers*each)
	for w := range writers {
		store := a
		if w%2 == 1 {
			store = b
		}
		wg.Go(func() {
			for i := range each {
				rec := domain.ProvenanceRecord{Label: domain.LabelUntrusted, Values: []domain.ValueHash{vh(w*each + i)}}
				if err := store.Record(ctx, sess, rec, t0, 30*time.Minute); err != nil {
					errs <- err
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	if n := len(errs); n > 0 {
		t.Fatalf("%d of %d records failed, first: %v", n, writers*each, <-errs)
	}
	var all []domain.ValueHash
	for i := range writers * each {
		all = append(all, vh(i))
	}
	for name, s := range map[string]*Provenance{"a": a, "b": b} {
		v, err := s.Lookup(ctx, sess, all, t0)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(v.Labels) != len(all) {
			t.Fatalf("replica %s sees %d of %d values", name, len(v.Labels), len(all))
		}
	}
	info, err := rawKV(t, bucket).Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := a.b.js.Stream(ctx, "KV_"+info.Bucket())
	if err != nil {
		t.Fatal(err)
	}
	si, err := stream.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := si.State.LastSeq; got > writers*each/4 {
		t.Errorf("%d records made %d writes, want the waiting ones merged", writers*each, got)
	}
}

// Changes to one key that are written together each keep their own result:
// the session bound refuses exactly the sessions past it, and the others are
// counted.
func TestBusyIndexKeepsItsBound(t *testing.T) {
	const bound, sessions = 20, 64
	bucket := freshBucket()
	s := replica(t, bucket, Keys{Current: key1}, bound, 0, 0).Provenance
	ctx := context.Background()
	var wg sync.WaitGroup
	var kept, refused atomic.Int64
	for i := range sessions {
		wg.Go(func() {
			key := domain.ProvenanceKey{Agent: "spiffe://x/a", Session: fmt.Sprintf("s%d", i)}
			err := s.Record(ctx, key, domain.ProvenanceRecord{Label: domain.LabelUntrusted}, t0, 30*time.Minute)
			switch {
			case err == nil:
				kept.Add(1)
			case errors.Is(err, ports.ErrCapacity):
				refused.Add(1)
			default:
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if kept.Load() != bound || refused.Load() != sessions-bound {
		t.Fatalf("%d sessions counted and %d refused, want %d and %d", kept.Load(), refused.Load(), bound, sessions-bound)
	}
}

// A caller that gives up while its change waits for the key leaves nothing
// written and does not hold up the writer.
func TestAWaitingChangeCanBeWithdrawn(t *testing.T) {
	bucket := freshBucket()
	b := replica(t, bucket, Keys{Current: key1}, 0, 0, 0).Provenance.b
	ctx := context.Background()
	started, release, first := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	var once sync.Once
	go func() {
		first <- b.update(ctx, "k", func([]byte, bool) ([]byte, error) {
			once.Do(func() { close(started) })
			<-release
			return []byte("first"), nil
		})
	}()
	<-started
	short, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	err := b.update(short, "k", func([]byte, bool) ([]byte, error) {
		t.Error("the withdrawn change was applied")
		return []byte("second"), nil
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a change that waited past its deadline returned %v", err)
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	val, _, ok, err := b.get(ctx, "k")
	if err != nil || !ok || string(val) != "first" {
		t.Fatalf("the key holds %q %v %v", val, ok, err)
	}
}

// raced runs other between the first read of key and the write that follows,
// so that write loses its compare-and-swap.
type raced struct {
	natsjs.KeyValue
	key   string
	other func()
	reads int
}

func (r *raced) Get(ctx context.Context, key string) (natsjs.KeyValueEntry, error) {
	e, err := r.KeyValue.Get(ctx, key)
	if key == r.key {
		if r.reads++; r.reads == 1 {
			r.other()
		}
	}
	return e, err
}

// The mark of a session that read a prompt injection, written by one guard,
// is read by another, also when the write lost a swap to the other guard and
// was made again.
func TestFlaggedMarkSurvivesALostSwap(t *testing.T) {
	ctx := context.Background()
	bucket := freshBucket()
	a := replica(t, bucket, Keys{Current: key1}, 0, 0, 0).Provenance
	b := replica(t, bucket, Keys{Current: key1}, 0, 0, 0).Provenance
	mark := func(s *Provenance, at time.Time) {
		if err := s.Record(ctx, sess, domain.ProvenanceRecord{Label: domain.LabelFlagged}, at, 30*time.Minute); err != nil {
			t.Error(err)
		}
	}
	idx, err := labelIndex(domain.LabelFlagged)
	if err != nil {
		t.Fatal(err)
	}
	race := &raced{KeyValue: a.b.kv, key: labelKey(keyID(mac(key1, "session", sess.Agent, sess.Session)), idx),
		other: func() { mark(b, t0) }}
	a.b.kv = race
	mark(a, t0.Add(10*time.Minute))
	if race.reads < 2 {
		t.Fatalf("the key was read %d times: the swap was not lost", race.reads)
	}
	// Only the write of a covers 35 minutes: it must have gone in after the
	// one of b.
	for name, s := range map[string]*Provenance{"a": a, "b": b} {
		v, err := s.Lookup(ctx, sess, nil, t0.Add(35*time.Minute))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if v.Live != domain.LabelFlagged || v.AgentLive != 0 {
			t.Errorf("guard %s sees live %b, agent-wide %b", name, v.Live, v.AgentLive)
		}
	}
	other := domain.ProvenanceKey{Agent: sess.Agent, Session: "another"}
	if v, err := b.Lookup(ctx, other, nil, t0); err != nil || v.Live != 0 || v.AgentLive != 0 {
		t.Errorf("another session of the agent sees the mark: %+v, %v", v, err)
	}
}
