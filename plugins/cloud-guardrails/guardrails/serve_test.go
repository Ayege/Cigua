package guardrails

import (
	"context"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
)

// served is a running Serve with one backend that blocks until release is
// closed, and a health Watch stream that is open when it shuts down.
type served struct {
	addr     string
	conn     *grpc.ClientConn
	watch    healthpb.Health_WatchClient
	shutdown context.CancelFunc
	release  chan struct{}
	entered  chan struct{}
	stopped  chan error // Serve's result
}

func serve(t *testing.T, d Drain) *served {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &served{addr: lis.Addr().String(), release: make(chan struct{}), entered: make(chan struct{}, 8), stopped: make(chan error, 1)}
	blocked := stub{"openai", []string{idToxic}, func(ctx context.Context, _ Input) ([]*pluginv1.Detection, error) {
		s.entered <- struct{}{}
		select {
		case <-s.release:
			return []*pluginv1.Detection{det("openai", idToxic, 0.8, "violence")}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}
	ctx, cancel := context.WithCancel(context.Background())
	s.shutdown = cancel
	t.Cleanup(cancel)
	go func() { s.stopped <- Serve(ctx, lis, (&logs{}).server(blocked), d) }()
	s.conn = s.dial(t)
	s.watch, err = healthpb.NewHealthClient(s.conn).Watch(context.Background(), &healthpb.HealthCheckRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if st, err := s.watch.Recv(); err != nil || st.GetStatus() != healthpb.HealthCheckResponse_SERVING {
		t.Fatalf("before shutdown: %v %v", st, err)
	}
	return s
}

func (s *served) dial(t *testing.T) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient(s.addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// detect starts a Detect on conn and returns its detections and error.
func detect(conn *grpc.ClientConn) (found chan int, errc chan error) {
	found, errc = make(chan int, 1), make(chan error, 1)
	go func() {
		resp, err := pluginv1.NewDetectorClient(conn).Detect(context.Background(), promptReq("text"))
		found <- len(resp.GetDetections())
		errc <- err
	}()
	return found, errc
}

// notServing waits for the shutdown's NOT_SERVING on the Watch stream.
func (s *served) notServing(t *testing.T) {
	t.Helper()
	if st, err := s.watch.Recv(); err != nil || st.GetStatus() != healthpb.HealthCheckResponse_NOT_SERVING {
		t.Fatalf("shutdown must report NOT_SERVING first: %v %v", st, err)
	}
}

func TestServeDrainsInFlightCallsAndReportsNotServingFirst(t *testing.T) {
	s := serve(t, Drain{Grace: time.Minute})
	found, errc := detect(s.conn)
	<-s.entered
	s.shutdown()
	s.notServing(t)
	select {
	case err := <-s.stopped:
		t.Fatalf("Serve returned with a call in flight: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(s.release)
	if n, err := <-found, <-errc; err != nil || n != 1 {
		t.Fatalf("the call in flight at shutdown must complete: %d detections, %v", n, err)
	}
	if err := <-s.stopped; err != nil {
		t.Fatalf("Serve: %v", err)
	}
}

func TestServeCutsCallsThatOutliveTheGrace(t *testing.T) {
	s := serve(t, Drain{Grace: 20 * time.Millisecond})
	defer close(s.release)
	_, errc := detect(s.conn)
	<-s.entered
	s.shutdown()
	if err := <-s.stopped; err != nil {
		t.Fatalf("Serve must return after the grace period: %v", err)
	}
	if err := <-errc; err == nil {
		t.Fatal("the call that outlived the grace period cannot have succeeded")
	}
}

// B99: a health Watch stream never ends on its own; the shutdown must not
// wait the whole grace period for it.
func TestServeDoesNotWaitForHealthWatchStreams(t *testing.T) {
	s := serve(t, Drain{Grace: time.Minute})
	s.shutdown()
	s.notServing(t)
	select {
	case err := <-s.stopped:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve waited for the open health Watch stream")
	}
	if _, err := s.watch.Recv(); err == nil {
		t.Fatal("the Watch stream must end with the server")
	}
}

// B99: between NOT_SERVING and refusing calls, the plugin keeps serving for
// the drain delay, so a call routed to it before its endpoint is removed is
// answered, not refused with Unavailable.
func TestServeAnswersNewCallsDuringTheDrainDelay(t *testing.T) {
	s := serve(t, Drain{Delay: 500 * time.Millisecond, Grace: time.Minute})
	close(s.release)
	start := time.Now()
	s.shutdown()
	s.notServing(t)
	found, errc := detect(s.dial(t)) // a new connection, as from a guard that resolved the pod late
	if n, err := <-found, <-errc; err != nil || n != 1 {
		t.Fatalf("a call during the drain delay must be answered: %d detections, %v", n, err)
	}
	if err := <-s.stopped; err != nil || time.Since(start) < 500*time.Millisecond {
		t.Fatalf("Serve must keep serving for the drain delay: returned after %v (%v)", time.Since(start), err)
	}
}
