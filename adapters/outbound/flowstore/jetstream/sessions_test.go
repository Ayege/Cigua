package jetstream

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	natsjs "github.com/nats-io/nats.go/jetstream"

	"github.com/ayege/cigua/adapters/outbound/flowstore/flowstoretest"
	"github.com/ayege/cigua/adapters/outbound/sessionstore/sessionstoretest"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

func TestSessionsContract(t *testing.T) {
	sessionstoretest.Run(t, func(t *testing.T) (a, b ports.SessionStore) {
		bucket := freshBucket()
		return replica(t, bucket, Keys{Current: key1}, 0, 0, 0).Sessions, replica(t, bucket, Keys{Current: key1}, 0, 0, 0).Sessions
	})
}

func TestSessionsPerAgentContract(t *testing.T) {
	sessionstoretest.PerAgent(t, func(t *testing.T, perAgent int) (a, b ports.SessionStore) {
		bucket := freshBucket()
		cfg := Config{Bucket: bucket, Keys: Keys{Current: key1}, SessionMaxPerAgent: perAgent}
		return attach(t, cfg).Sessions, attach(t, cfg).Sessions
	})
}

// B505: one agent holds at most SessionMaxPerAgent first-seen keys; past
// it FirstSeen refuses with ErrLimit and records nothing, another agent is
// not held by it, and a seen session is still told it was seen.
func TestSessionsSeenPerAgent(t *testing.T) {
	ctx := context.Background()
	cfg := Config{Bucket: freshBucket(), Keys: Keys{Current: key1}, SessionMaxPerAgent: 2}
	a, b := attach(t, cfg).Seen, attach(t, cfg).Seen
	for _, s := range []string{"s1", "s2"} {
		if first, err := a.FirstSeen(ctx, "spiffe://x/flood", s, t0, time.Hour); err != nil || !first {
			t.Fatalf("%s within the bound: %v, %v", s, first, err)
		}
	}
	if _, err := b.FirstSeen(ctx, "spiffe://x/flood", "s3", t0, time.Hour); !errors.Is(err, ports.ErrLimit) {
		t.Fatalf("a third session of one agent: %v, want ErrLimit", err)
	}
	if first, err := b.FirstSeen(ctx, "spiffe://x/flood", "s1", t0, time.Hour); err != nil || first {
		t.Fatalf("a seen session at the bound: %v, %v", first, err)
	}
	if first, err := b.FirstSeen(ctx, "spiffe://x/other", "s3", t0, time.Hour); err != nil || !first {
		t.Fatalf("another agent: %v, %v", first, err)
	}
	// First-seen keys have a bound of their own: they never crowd out the
	// agent's session features.
	if _, err := attach(t, cfg).Sessions.Update(ctx, "spiffe://x/flood", sessKey, t0, time.Hour, addBlock(t0)); err != nil {
		t.Fatalf("session features next to a full first-seen bound: %v", err)
	}
	if first, err := a.FirstSeen(ctx, "spiffe://x/flood", "s3", t0.Add(2*time.Hour), time.Hour); err != nil || !first {
		t.Fatalf("expired first-seen keys make room: %v, %v", first, err)
	}
}

// B505: a full session bucket drops its least recently written records
// (DiscardOld) instead of refusing every write, so a full bucket no longer
// turns session assessment off for every agent; the other buckets still
// refuse new records (DiscardNew), which fail closed. A bucket made before
// is updated on attach.
func TestFullSessionBucketDropsOldest(t *testing.T) {
	ctx := context.Background()
	bucket := freshBucket()
	js, err := natsjs.New(connect(t))
	if err != nil {
		t.Fatal(err)
	}
	before := sessionStreamConfig(bucket+"-sessions", 1, 16<<10)
	before.Discard = natsjs.DiscardNew
	if _, err := js.CreateStream(ctx, before); err != nil {
		t.Fatal(err)
	}
	s := attach(t, Config{Bucket: bucket, Keys: Keys{Current: key1}, MaxBytes: 16 << 10}).Sessions
	for name, want := range map[string]natsjs.DiscardPolicy{bucket + "-sessions": natsjs.DiscardOld, bucket: natsjs.DiscardNew, bucket + "-plans": natsjs.DiscardNew} {
		st, err := js.Stream(ctx, "KV_"+name)
		if err != nil {
			t.Fatal(err)
		}
		if got := st.CachedInfo().Config.Discard; got != want {
			t.Fatalf("%s: discard %v, want %v", name, got, want)
		}
	}
	for i := range 400 {
		agent := fmt.Sprintf("spiffe://x/a%d", i)
		if _, err := s.Update(ctx, agent, "s\x00"+agent+"\x00s1", t0, time.Hour, addBlock(t0)); err != nil {
			t.Fatalf("write %d to a full session bucket: %v", i, err)
		}
	}
	if _, err := rawKV(t, bucket+"-sessions").Get(ctx, sessionKey(key1, "s\x00spiffe://x/a0\x00s1")); !errors.Is(err, natsjs.ErrKeyNotFound) {
		t.Fatalf("the oldest record is still there: %v", err)
	}
}

// B505: an identity that opens sessions without end is held to its own
// bound, so it cannot push another identity's session out of a bucket of
// bounded size, and that session's escalation still trips CG-MT-001.
// Without the bound the flood filled the bucket and, with the oldest
// records dropped, took the victim's turns with it.
func TestSessionFloodByOneIdentity(t *testing.T) {
	bucket := freshBucket()
	clock := &fixedClock{t: t0}
	cfg := Config{Bucket: bucket, Keys: Keys{Current: key1}, MaxBytes: 32 << 10, SessionMaxPerAgent: 8}
	var refused int
	as := &app.AssessSession{Store: attach(t, cfg).Sessions, Catalog: catalog.Default(), Clock: clock,
		OnError: func(err error) {
			if errors.Is(err, ports.ErrLimit) {
				refused++
			}
		}}
	prof := domain.DefaultProfile()
	prof.Session = domain.SessionPolicy{Enabled: true}
	turn := func(agent, session string, i int, score float64) []domain.Detection {
		c := domain.Content{Direction: domain.DirectionPrompt, Body: []byte(fmt.Sprintf("turn %d", i)),
			Attributes: map[string]string{app.AttrAgent: agent, app.AttrSession: session}}
		dets, _, _ := as.Assess(context.Background(), prof, c, []domain.Detection{{ID: "CG-PI-001", Score: score, Detector: "d"}})
		return dets
	}
	var dets []domain.Detection
	for i, score := range []float64{0.25, 0.3, 0.38} {
		clock.t = clock.t.Add(30 * time.Second)
		dets = turn("spiffe://x/victim", "v1", i, score)
		for j := range 150 {
			turn("spiffe://x/flood", fmt.Sprintf("f%d-%d", i, j), j, 0)
		}
	}
	if len(dets) == 0 || dets[0].ID != domain.DetectionMultiTurnEscalation {
		t.Fatalf("the victim's escalation did not trip after the flood: %+v", dets)
	}
	if refused == 0 {
		t.Fatal("the flood was never refused")
	}
}

func TestSessionsSeenContract(t *testing.T) {
	flowstoretest.SessionsSeen(t, func() (a, b ports.SessionSeenStore) {
		bucket := freshBucket()
		return replica(t, bucket, Keys{Current: key1}, 0, 0, 0).Seen, replica(t, bucket, Keys{Current: key1}, 0, 0, 0).Seen
	})
}

// B454: during a key rotation a session first seen under the previous key
// is not new; after the grace window only the current key counts.
func TestSessionsSeenKeyRotation(t *testing.T) {
	ctx := context.Background()
	bucket := freshBucket()
	before := replica(t, bucket, Keys{Current: key1}, 0, 0, 0).Seen
	during := replica(t, bucket, Keys{Current: key2, Previous: key1}, 0, 0, 0).Seen
	after := replica(t, bucket, Keys{Current: key2}, 0, 0, 0).Seen
	if first, err := before.FirstSeen(ctx, "spiffe://x/a", "s1", t0, time.Hour); err != nil || !first {
		t.Fatalf("under the old key: %v, %v", first, err)
	}
	if first, err := during.FirstSeen(ctx, "spiffe://x/a", "s1", t0, time.Hour); err != nil || first {
		t.Fatalf("during the grace window a session seen under the previous key is new: %v, %v", first, err)
	}
	if first, err := after.FirstSeen(ctx, "spiffe://x/a", "s1", t0, time.Hour); err != nil || !first {
		t.Fatalf("after the grace window only the current key counts: %v, %v", first, err)
	}
}

const sessKey = "s\x00spiffe://x/a\x00s1"

func addBlock(at time.Time) func(*domain.SessionState) {
	return func(st *domain.SessionState) { st.Blocks = append(st.Blocks, at) }
}

func sessUpdate(t *testing.T, s *Sessions, at time.Time, fn func(*domain.SessionState)) (domain.SessionState, error) {
	t.Helper()
	return s.Update(context.Background(), "spiffe://x/a", sessKey, at, 30*time.Minute, fn)
}

// A record NATS lost, or one written without the deployment's key, is
// reported once on the update that finds it; the update goes in over an
// empty state, and the session is assessed again from there (fail open,
// ADR-0036).
func TestSessionLossAndForgeryReportedOnce(t *testing.T) {
	ctx := context.Background()
	for name, spoil := range map[string]func(t *testing.T, kv natsjs.KeyValue, k string){
		"deleted": func(t *testing.T, kv natsjs.KeyValue, k string) {
			if err := kv.Delete(ctx, k); err != nil {
				t.Fatal(err)
			}
		},
		"forged": func(t *testing.T, kv natsjs.KeyValue, k string) {
			b, err := sessionRecord{expires: t0.Add(time.Hour).UnixNano(), writes: 99}.encode(nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := kv.Put(ctx, k, append(b, tag(key2, k, b)...)); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			bucket := freshBucket()
			a := replica(t, bucket, Keys{Current: key1}, 0, 0, 0).Sessions
			if _, err := sessUpdate(t, a, t0, addBlock(t0)); err != nil {
				t.Fatal(err)
			}
			spoil(t, rawKV(t, bucket+"-sessions"), sessionKey(key1, sessKey))
			want := ErrStateLost
			if name == "forged" {
				want = ErrTampered
			}
			st, err := sessUpdate(t, a, t0.Add(time.Minute), addBlock(t0.Add(time.Minute)))
			if !errors.Is(err, want) || len(st.Blocks) != 1 {
				t.Fatalf("got %d blocks, %v; want 1 and %v", len(st.Blocks), err, want)
			}
			st, err = sessUpdate(t, a, t0.Add(2*time.Minute), addBlock(t0.Add(2*time.Minute)))
			if err != nil || len(st.Blocks) != 2 {
				t.Fatalf("after the report: %d blocks, %v", len(st.Blocks), err)
			}
		})
	}
	t.Run("an older record", func(t *testing.T) {
		bucket := freshBucket()
		a := replica(t, bucket, Keys{Current: key1}, 0, 0, 0).Sessions
		kv := rawKV(t, bucket+"-sessions")
		k := sessionKey(key1, sessKey)
		if _, err := sessUpdate(t, a, t0, addBlock(t0)); err != nil {
			t.Fatal(err)
		}
		old, err := kv.Get(ctx, k)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sessUpdate(t, a, t0, addBlock(t0)); err != nil {
			t.Fatal(err)
		}
		if _, err := kv.Put(ctx, k, old.Value()); err != nil {
			t.Fatal(err)
		}
		if _, err := sessUpdate(t, a, t0.Add(time.Minute), func(*domain.SessionState) {}); !errors.Is(err, ErrStateLost) {
			t.Fatalf("a record with fewer writes: %v", err)
		}
	})
}

// During a key rotation, a session written under the previous key is read
// and moves to the current key.
func TestSessionKeyRotation(t *testing.T) {
	bucket := freshBucket()
	before := replica(t, bucket, Keys{Current: key1}, 0, 0, 0).Sessions
	during := replica(t, bucket, Keys{Current: key2, Previous: key1}, 0, 0, 0).Sessions
	after := replica(t, bucket, Keys{Current: key2}, 0, 0, 0).Sessions
	turn := func(st *domain.SessionState) {
		st.Turns = append(st.Turns, domain.SessionTurn{At: t0, Hash: [16]byte{7}, Direction: domain.DirectionPrompt, Level: 0.3})
	}
	if _, err := sessUpdate(t, before, t0, turn); err != nil {
		t.Fatal(err)
	}
	st, err := sessUpdate(t, during, t0.Add(time.Minute), addBlock(t0))
	if err != nil || len(st.Turns) != 1 || st.Turns[0].Hash != [16]byte{7} || len(st.Blocks) != 1 {
		t.Fatalf("during the grace window: %+v %v", st, err)
	}
	if st, err := sessUpdate(t, after, t0.Add(2*time.Minute), func(*domain.SessionState) {}); err != nil || len(st.Turns) != 1 || len(st.Blocks) != 1 {
		t.Fatalf("after the grace window the moved session is kept: %+v %v", st, err)
	}
}

// SEC-08: the bucket holds no agent or session id and no turn hash; each
// record carries a per-message TTL.
func TestSessionStoredDataIsKeyed(t *testing.T) {
	ctx := context.Background()
	bucket := freshBucket()
	s := replica(t, bucket, Keys{Current: key1}, 0, 0, 0).Sessions
	hash := [16]byte{0xC0, 0xFF, 0xEE, 0x15, 0x60, 0x0D}
	if _, err := sessUpdate(t, s, t0, func(st *domain.SessionState) {
		st.Turns = append(st.Turns, domain.SessionTurn{At: t0, Hash: hash, Direction: domain.DirectionPrompt})
	}); err != nil {
		t.Fatal(err)
	}
	js, err := natsjs.New(connect(t))
	if err != nil {
		t.Fatal(err)
	}
	st, err := js.Stream(ctx, "KV_"+bucket+"-sessions")
	if err != nil {
		t.Fatal(err)
	}
	if c := st.CachedInfo().Config; !c.AllowMsgTTL || c.MaxAge != 0 || c.AllowDirect || c.Storage != natsjs.FileStorage {
		t.Fatalf("bucket config %+v", c)
	}
	k := sessionKey(key1, sessKey)
	msg, err := st.GetLastMsgForSubject(ctx, "$KV."+bucket+"-sessions."+k)
	if err != nil {
		t.Fatal(err)
	}
	if ttl := msg.Header.Get("Nats-TTL"); ttl == "" {
		t.Fatal("the record has no per-message TTL")
	}
	for _, secret := range [][]byte{[]byte("spiffe://x/a"), []byte("s1"), hash[:6]} {
		if bytes.Contains([]byte(k), secret) || bytes.Contains(msg.Data, secret) {
			t.Fatalf("record %s holds %q", k, secret)
		}
	}
}

// NATS removes a session record once its TTL passes, so the bucket holds
// only live state whatever TTL a profile sets.
func TestSessionRecordExpiresInNATS(t *testing.T) {
	ctx := context.Background()
	bucket := freshBucket()
	s := replica(t, bucket, Keys{Current: key1}, 0, 0, 0).Sessions
	if _, err := s.Update(ctx, "spiffe://x/a", sessKey, time.Now(), time.Millisecond, addBlock(t0)); err != nil {
		t.Fatal(err)
	}
	kv := rawKV(t, bucket+"-sessions")
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, err := kv.Get(ctx, sessionKey(key1, sessKey))
		if errors.Is(err, natsjs.ErrKeyNotFound) {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			t.Fatal("the record outlived its TTL")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// B24: a crescendo whose turns alternate between two guard replicas trips
// CG-MT-001 on its third suspicious turn, as on one replica. With each
// replica's own memory store (the wiring before B24) neither replica saw
// more than two turns, and it never tripped.
func TestSessionSpreadOverReplicasIsAssessedWhole(t *testing.T) {
	bucket := freshBucket()
	clock := &fixedClock{t: t0}
	replicas := [2]*app.AssessSession{}
	for i := range replicas {
		replicas[i] = &app.AssessSession{Store: replica(t, bucket, Keys{Current: key1}, 0, 0, 0).Sessions, Catalog: catalog.Default(), Clock: clock}
	}
	prof := domain.DefaultProfile()
	prof.Session = domain.SessionPolicy{Enabled: true}
	for i, score := range []float64{0.25, 0.3, 0.38, 0.45} {
		clock.t = clock.t.Add(30 * time.Second)
		c := domain.Content{Direction: domain.DirectionPrompt, Body: []byte(fmt.Sprintf("turn %d", i)),
			Attributes: map[string]string{app.AttrAgent: "spiffe://x/a", app.AttrSession: "s1"}}
		dets, _, err := replicas[i%2].Assess(context.Background(), prof, c, []domain.Detection{{ID: "CG-PI-001", Score: score, Detector: "d"}})
		if err != nil {
			t.Fatal(err)
		}
		tripped := len(dets) > 0 && dets[0].ID == domain.DetectionMultiTurnEscalation
		if tripped != (i >= 2) {
			t.Fatalf("turn %d: session detections %+v", i+1, dets)
		}
	}
}

type fixedClock struct{ t time.Time }

func (c *fixedClock) Now() time.Time { return c.t }
