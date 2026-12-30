package jetstream

import (
	"context"
	"encoding/binary"
	"strconv"
	"strings"
	"testing"
	"time"

	natsjs "github.com/nats-io/nats.go/jetstream"

	"github.com/ayege/cigua/core/domain"
)

// stalledSources is a bucket whose source keys cannot be written in time.
type stalledSources struct{ natsjs.KeyValue }

func (s stalledSources) Create(ctx context.Context, key string, val []byte, opts ...natsjs.KVCreateOpt) (uint64, error) {
	if strings.HasPrefix(key, "o.") {
		<-ctx.Done()
		return 0, ctx.Err()
	}
	return s.KeyValue.Create(ctx, key, val, opts...)
}

// The source write is best effort: a slow one must not take the time of the
// writes a decision depends on, the label and its agent-wide copy.
func TestSlowSourceWriteDoesNotFailARecord(t *testing.T) {
	ctx := context.Background()
	p := replica(t, freshBucket(), Keys{Current: key1}, 0, 0, 0).Provenance
	p.b.kv = stalledSources{p.b.kv}
	rec := domain.ProvenanceRecord{Label: domain.LabelUntrusted, Values: []domain.ValueHash{vh(1)},
		Sources: []domain.SourcedValues{{Source: domain.ContentSource{Kind: domain.SourceToolResult, Time: t0}, Values: []domain.ValueHash{vh(1)}}}}
	if err := p.Record(ctx, sess, rec, t0, 30*time.Minute); err != nil {
		t.Fatalf("Record: %v", err)
	}
	other := domain.ProvenanceKey{Agent: sess.Agent}
	v, err := p.Lookup(ctx, other, []domain.ValueHash{vh(1)}, t0.Add(time.Minute))
	if err != nil || v.AgentLive&domain.LabelUntrusted == 0 {
		t.Fatalf("the agent-wide label: %+v %v", v, err)
	}
}

// A source key stays under the message limit however much a session reads:
// MaxSources sources, maxSourced values, the first kept. Values past either
// bound are still in the label set, which alone decides.
func TestSourceKeyIsBounded(t *testing.T) {
	ctx := context.Background()
	bucket := freshBucket()
	// The race detector makes a write of this size slower than the default.
	p := attach(t, Config{Bucket: bucket, Keys: Keys{Current: key1}, Timeout: time.Minute}).Provenance
	// The longest names, of the character JSON writes longest.
	long := strings.Repeat("<", domain.MaxSourceName)
	value := func(i int) (h domain.ValueHash) {
		binary.BigEndian.PutUint32(h[:], uint32(i)) // #nosec G115 -- a small test counter
		return h
	}
	rec := domain.ProvenanceRecord{Label: domain.LabelUntrusted}
	// The first source carries a few more, so that both bounds are reached.
	per, first0 := maxSourced/domain.MaxSources, maxSourced%domain.MaxSources+10
	next := 0
	for i := range domain.MaxSources + 10 {
		s := domain.SourcedValues{Source: domain.ContentSource{Kind: domain.SourceWritten, Tool: long, Server: long,
			CallID: strconv.Itoa(i) + long, RequestID: long, Detector: long, Finding: domain.DetectionID(long), Time: t0}}
		// The most origins one source holds: too long together for one key.
		for range 4 {
			o := s.Source
			o.Kind, o.From = domain.SourceToolResult, nil
			s.Source.From = append(s.Source.From, o)
		}
		n := per
		if i == 0 {
			n += first0
		}
		for range n {
			s.Values = append(s.Values, value(next))
			next++
		}
		rec.Values, rec.Sources = append(rec.Values, s.Values...), append(rec.Sources, s)
	}
	for range 2 { // the history is sent again
		if err := p.Record(ctx, sess, rec, t0, 30*time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	key := originKey(keyID(mac(key1, "session", sess.Agent, sess.Session)), 0)
	b, _, ok, err := p.b.get(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	l := decodeSources(b, ok, t0.UnixNano())
	if len(l.All) != domain.MaxSources || len(l.Of) != maxSourced || l.All[0].CallID != "0"+long || len(b) >= 1<<20 {
		t.Fatalf("%d sources, %d values, %d bytes", len(l.All), len(l.Of), len(b))
	}
	t.Logf("%d sources, %d values, %d bytes", len(l.All), len(l.Of), len(b))
	first, past := value(0), value(len(rec.Values)-1)
	v, err := p.Lookup(ctx, sess, []domain.ValueHash{first, past}, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if v.Sources[first].Order != 1 || v.Labels[past]&domain.LabelUntrusted == 0 {
		t.Fatalf("view = %+v", v)
	}
	if _, ok := v.Sources[past]; ok {
		t.Fatal("a value past the bound has a source")
	}
}
