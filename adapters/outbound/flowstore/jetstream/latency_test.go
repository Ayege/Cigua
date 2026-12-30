package jetstream

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	mrand "math/rand/v2"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// TestStoreLatency measures the store operations of one guard against the
// NATS server at CIGUA_NATS_URL (skipped without it): a flow-state record of
// a session already counted, and the owner's renewal of an A2A binding while
// it holds 1 to 10,000 bindings, the first renewal of a binding apart from
// the later ones. CIGUA_NATS_REPLICAS is the buckets' copies (default 3) and
// CIGUA_NATS_LEADER a server that is asked to lead them, so two runs compare.
// It makes buckets of its own and deletes them. Build it with
// go test -c and run it where a guard would run:
//
//	CIGUA_NATS_URL=nats://nats:4222 ./jetstream.test -test.run StoreLatency -test.v
func TestStoreLatency(t *testing.T) {
	url := os.Getenv("CIGUA_NATS_URL")
	if url == "" {
		t.Skip("CIGUA_NATS_URL is not set")
	}
	replicas := DefaultReplicas
	if v := os.Getenv("CIGUA_NATS_REPLICAS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			t.Fatalf("CIGUA_NATS_REPLICAS: %v", err)
		}
		replicas = n
	}
	random := make([]byte, 40)
	_, _ = rand.Read(random)
	bucket := "bench-" + hex.EncodeToString(random[32:])
	ctx := context.Background()
	s, err := Open(ctx, Config{URL: url, Bucket: bucket, Replicas: replicas, Keys: Keys{Current: random[:32]},
		LabelTTL: 30 * time.Minute, PlanTTL: 8 * time.Hour, A2ATTL: a2aTTL})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, suffix := range []string{"", "-plans", "-sessions", "-playbooks", "-policy", "-a2a"} {
			if err := s.A2A.b.js.DeleteStream(context.Background(), "KV_"+bucket+suffix); err != nil {
				t.Logf("delete %s%s: %v", bucket, suffix, err)
			}
		}
		s.Close()
	})

	if leader := os.Getenv("CIGUA_NATS_LEADER"); leader != "" {
		for _, suffix := range []string{"", "-a2a"} {
			stream := "KV_" + bucket + suffix
			if _, err := s.A2A.b.js.Conn().Request("$JS.API.STREAM.LEADER.STEPDOWN."+stream,
				[]byte(`{"placement":{"preferred":"`+leader+`"}}`), 5*time.Second); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(5 * time.Second)
		for _, suffix := range []string{"", "-a2a"} {
			st, err := s.A2A.b.js.Stream(ctx, "KV_"+bucket+suffix)
			if err != nil {
				t.Fatal(err)
			}
			info, err := st.Info(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if info.Cluster == nil || info.Cluster.Leader != leader {
				t.Logf("%s%s is not led by %s: %+v", bucket, suffix, leader, info.Cluster)
			}
		}
	}

	const samples = 1000
	report := func(what string, took []time.Duration) {
		slices.Sort(took)
		at := func(p int) time.Duration { return took[min(len(took)-1, len(took)*p/100)].Round(10 * time.Microsecond) }
		t.Logf("replicas %d  %-34s n=%d p50 %s p95 %s p99 %s", replicas, what, len(took), at(50), at(95), at(99))
	}

	key := domain.ProvenanceKey{Agent: "spiffe://bench.test/record", Session: "s"}
	var took []time.Duration
	for i := range samples + 1 {
		start := time.Now()
		if err := s.Provenance.Record(ctx, key, domain.ProvenanceRecord{Label: domain.LabelUntrusted, Values: []domain.ValueHash{vh(i % 8)}}, start, 30*time.Minute); err != nil {
			t.Fatalf("Record: %v", err)
		}
		if i > 0 { // the first also counts the session
			took = append(took, time.Since(start))
		}
	}
	report("flow record, known session", took)

	lim := ports.A2ABindingLimits{Max: 100000, PerAgent: 10000}
	for _, size := range []int{1, 100, 1000, 10000} {
		agent := "spiffe://bench.test/owner-" + strconv.Itoa(size)
		bind := func(i int) time.Duration {
			now := time.Now()
			b := domain.A2ABinding{Ref: domain.A2ARef{Kind: domain.A2AContext, ID: strconv.Itoa(size) + "-" + strconv.Itoa(i)},
				Agent: agent, Session: "s", Created: now, ExpiresAt: now.Add(a2aTTL)}
			got, err := s.A2A.Bind(ctx, b, now, lim)
			if err != nil || got.Agent != agent {
				t.Fatalf("Bind %d of %d: %+v %v", i, size, got.Agent, err)
			}
			return time.Since(now)
		}
		for i := range size {
			bind(i)
		}
		// The first renewal of up to 200 of them, then later renewals of the
		// same ones, as an owner that keeps using its contexts makes.
		used := mrand.Perm(size)[:min(size, 200)] // #nosec G404 -- which bindings to renew
		took = took[:0]
		for _, i := range used {
			took = append(took, bind(i))
		}
		report("first renewal, owner holds "+strconv.Itoa(size), took)
		took = took[:0]
		for range samples {
			took = append(took, bind(used[mrand.IntN(len(used))])) // #nosec G404 -- which binding to renew
		}
		ik := "r." + keyID(mac(random[:32], "agent", agent))
		index, _, _, err := s.A2A.b.get(ctx, ik)
		if err != nil {
			t.Fatal(err)
		}
		report("later renewal, owner holds "+strconv.Itoa(size), took)
		t.Logf("replicas %d  owner index of %d bindings: %d bytes", replicas, size, len(index))
	}
}
