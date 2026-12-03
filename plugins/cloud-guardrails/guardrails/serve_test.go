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

// served runs Serve with one backend that blocks until release is closed,
// and starts a Detect that is in flight when served returns.
type served struct {
	conn     *grpc.ClientConn
	shutdown context.CancelFunc
	release  chan struct{}
	stopped  chan error // Serve's result
	detect   chan error // the in-flight Detect's result
	found    chan int
}

func serve(t *testing.T, grace time.Duration) *served {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &served{release: make(chan struct{}), stopped: make(chan error, 1), detect: make(chan error, 1), found: make(chan int, 1)}
	entered := make(chan struct{})
	blocked := stub{"openai", []string{idToxic}, func(ctx context.Context, _ Input) ([]*pluginv1.Detection, error) {
		close(entered)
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
	go func() { s.stopped <- Serve(ctx, lis, (&logs{}).server(blocked), grace) }()
	s.conn, err = grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.conn.Close() })
	go func() {
		resp, err := pluginv1.NewDetectorClient(s.conn).Detect(context.Background(), promptReq("text"))
		s.found <- len(resp.GetDetections())
		s.detect <- err
	}()
	<-entered
	return s
}

func TestServeDrainsInFlightCallsAndReportsNotServingFirst(t *testing.T) {
	s := serve(t, time.Minute)
	wctx, stopWatch := context.WithCancel(context.Background())
	defer stopWatch()
	watch, err := healthpb.NewHealthClient(s.conn).Watch(wctx, &healthpb.HealthCheckRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if st, err := watch.Recv(); err != nil || st.GetStatus() != healthpb.HealthCheckResponse_SERVING {
		t.Fatalf("before shutdown: %v %v", st, err)
	}
	s.shutdown()
	if st, err := watch.Recv(); err != nil || st.GetStatus() != healthpb.HealthCheckResponse_NOT_SERVING {
		t.Fatalf("shutdown must report NOT_SERVING while calls drain: %v %v", st, err)
	}
	select {
	case err := <-s.stopped:
		t.Fatalf("Serve returned with a call in flight: %v", err)
	default:
	}
	stopWatch()
	close(s.release)
	if n, err := <-s.found, <-s.detect; err != nil || n != 1 {
		t.Fatalf("the call in flight at shutdown must complete: %d detections, %v", n, err)
	}
	if err := <-s.stopped; err != nil {
		t.Fatalf("Serve: %v", err)
	}
}

func TestServeCutsCallsThatOutliveTheGrace(t *testing.T) {
	s := serve(t, 20*time.Millisecond)
	defer close(s.release)
	s.shutdown()
	if err := <-s.stopped; err != nil {
		t.Fatalf("Serve must return after the grace period: %v", err)
	}
	if err := <-s.detect; err == nil {
		t.Fatal("the call that outlived the grace period cannot have succeeded")
	}
}
