package jetstream

import (
	"context"
	"io"
	"net"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/ayege/cigua/core/domain"
)

// relay forwards TCP connections to target. silence stops the connections
// open at that moment from carrying anything, without closing them, as when a
// server's pod is deleted behind a virtual IP; later connections work. hold
// delays everything, as a cluster does that has just formed.
type relay struct {
	mu    sync.Mutex
	stops []chan struct{}
	until time.Time
}

func (r *relay) hold(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.until = time.Now().Add(d)
}

func (r *relay) held() time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return time.Until(r.until)
}

func (r *relay) serve(t *testing.T, target string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var conns []net.Conn
	t.Cleanup(func() {
		_ = l.Close()
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	go func() {
		for {
			in, err := l.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", target)
			if err != nil {
				_ = in.Close()
				continue
			}
			stop := make(chan struct{})
			r.mu.Lock()
			conns = append(conns, in, out)
			r.stops = append(r.stops, stop)
			r.mu.Unlock()
			go r.forward(in, out, stop)
			go r.forward(out, in, stop)
		}
	}()
	return "nats://" + l.Addr().String()
}

// forward copies from src to dst until stop closes; after that it reads and
// drops what comes.
func (r *relay) forward(dst, src net.Conn, stop chan struct{}) {
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		select {
		case <-stop:
			_, _ = io.Copy(io.Discard, src)
			return
		default:
		}
		if n > 0 {
			time.Sleep(r.held())
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			_ = dst.Close()
			return
		}
	}
}

func (r *relay) silence() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.stops {
		close(s)
	}
	r.stops = nil
}

// A NATS server that goes away without closing its connections is noticed by
// the pings, and the guard connects again: records fail for seconds, not for
// the minutes the client library's defaults would take.
func TestASilentServerIsLeft(t *testing.T) {
	ctx := context.Background()
	u, err := url.Parse(natsURL)
	if err != nil {
		t.Fatal(err)
	}
	var r relay
	s, err := Open(ctx, Config{URL: r.serve(t, u.Host), Bucket: freshBucket(), Keys: Keys{Current: key1},
		Replicas: 1, LabelTTL: 30 * time.Minute, PlanTTL: 8 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	record := func() error {
		return s.Provenance.Record(ctx, domain.ProvenanceKey{Agent: "a", Session: "s"},
			domain.ProvenanceRecord{Label: domain.LabelUntrusted}, time.Now(), 30*time.Minute)
	}
	if err := record(); err != nil {
		t.Fatal(err)
	}
	r.silence()
	if err := record(); err == nil {
		t.Fatal("a record through a silent connection succeeded: the relay does not do what this test needs")
	}
	start := time.Now()
	for err = record(); err != nil; err = record() {
		if time.Since(start) > 15*time.Second {
			t.Fatalf("records still fail %s after the server went silent: %v", time.Since(start).Round(time.Second), err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Logf("records work again %s after the server went silent", time.Since(start).Round(time.Second))
}

// A NATS cluster that has just formed, as at an install, answers a bucket's
// creation late. The guard asks again instead of exiting.
func TestBucketsOfASlowClusterAreCreated(t *testing.T) {
	u, err := url.Parse(natsURL)
	if err != nil {
		t.Fatal(err)
	}
	var r relay
	nc, err := nats.Connect(r.serve(t, u.Host))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	// Longer than the client library waits for one answer.
	r.hold(7 * time.Second)
	if _, err := Attach(context.Background(), nc, Config{Bucket: freshBucket(), Keys: Keys{Current: key1},
		Replicas: 1, LabelTTL: 30 * time.Minute, PlanTTL: 8 * time.Hour}); err != nil {
		t.Fatal(err)
	}
}
