package pluginserve

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
)

// blocking is a gRPC service whose calls wait until release is closed.
type blocking struct {
	pluginv1.UnimplementedDetectorServer
	entered chan struct{}
	release chan struct{}
}

func (b *blocking) Detect(ctx context.Context, _ *pluginv1.DetectRequest) (*pluginv1.DetectResponse, error) {
	b.entered <- struct{}{}
	select {
	case <-b.release:
		return &pluginv1.DetectResponse{}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// served is a running Serve with a health Watch stream that is open when it
// shuts down.
type served struct {
	*blocking
	addr     string
	conn     *grpc.ClientConn
	watch    healthpb.Health_WatchClient
	shutdown context.CancelFunc
	stopped  chan error // Serve's result
}

func serve(t *testing.T, d Drain, also ...*http.Server) *served {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &served{blocking: &blocking{entered: make(chan struct{}, 8), release: make(chan struct{})},
		addr: lis.Addr().String(), stopped: make(chan error, 1)}
	gs := grpc.NewServer()
	pluginv1.RegisterDetectorServer(gs, s.blocking)
	ctx, cancel := context.WithCancel(context.Background())
	s.shutdown = cancel
	t.Cleanup(cancel)
	go func() { s.stopped <- d.Serve(ctx, gs, lis, also...) }()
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

// call starts a call on conn and returns its error.
func call(conn *grpc.ClientConn) chan error {
	errc := make(chan error, 1)
	go func() {
		_, err := pluginv1.NewDetectorClient(conn).Detect(context.Background(), &pluginv1.DetectRequest{})
		errc <- err
	}()
	return errc
}

// notServing waits for the shutdown's NOT_SERVING on the Watch stream.
func (s *served) notServing(t *testing.T) {
	t.Helper()
	if st, err := s.watch.Recv(); err != nil || st.GetStatus() != healthpb.HealthCheckResponse_NOT_SERVING {
		t.Fatalf("shutdown must report NOT_SERVING first: %v %v", st, err)
	}
}

// returned waits for Serve's result, but not forever.
func (s *served) returned(t *testing.T, within time.Duration) {
	t.Helper()
	select {
	case err := <-s.stopped:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(within):
		t.Fatalf("Serve did not return within %v", within)
	}
}

func TestServeDrainsInFlightCallsAndReportsNotServingFirst(t *testing.T) {
	s := serve(t, Drain{Grace: time.Minute})
	errc := call(s.conn)
	<-s.entered
	s.shutdown()
	s.notServing(t)
	select {
	case err := <-s.stopped:
		t.Fatalf("Serve returned with a call in flight: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(s.release)
	if err := <-errc; err != nil {
		t.Fatalf("the call in flight at shutdown must complete: %v", err)
	}
	s.returned(t, 5*time.Second)
}

// B352: a call that outlives the grace is cut, so it cannot hold the
// shutdown until the kubelet kills the process.
func TestServeCutsCallsThatOutliveTheGrace(t *testing.T) {
	s := serve(t, Drain{Grace: 20 * time.Millisecond})
	defer close(s.release)
	errc := call(s.conn)
	<-s.entered
	s.shutdown()
	s.returned(t, 5*time.Second)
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
	s.returned(t, 5*time.Second)
	if _, err := s.watch.Recv(); err == nil {
		t.Fatal("the Watch stream must end with the server")
	}
}

// B99, B352: between NOT_SERVING and refusing calls, the server keeps
// serving for the drain delay, so a call routed to it before its endpoint is
// removed is answered, not refused with Unavailable.
func TestServeAnswersNewCallsDuringTheDrainDelay(t *testing.T) {
	const delay = 300 * time.Millisecond
	s := serve(t, Drain{Delay: delay, Grace: time.Minute})
	close(s.release)
	start := time.Now()
	s.shutdown()
	s.notServing(t)
	if err := <-call(s.dial(t)); err != nil { // a new connection, as from a caller that resolved the pod late
		t.Fatalf("a call during the drain delay must be answered: %v", err)
	}
	s.returned(t, 5*time.Second)
	if time.Since(start) < delay {
		t.Fatalf("Serve must keep serving for the drain delay: returned after %v", time.Since(start))
	}
}

// B352: the HTTP servers beside the gRPC server (the guard's Scan API and
// metrics) answer during the drain delay, then stop with it, and a request
// that outlives the grace is cut.
func TestServeStopsHTTPServersWithTheDrain(t *testing.T) {
	const delay = 300 * time.Millisecond
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}, 1), make(chan struct{})
	defer close(release)
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("/slow", func(_ http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	hs := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	go func() { _ = hs.Serve(lis) }()
	url := "http://" + lis.Addr().String()
	get := func(path string) error {
		c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 5 * time.Second}
		resp, err := c.Get(url + path)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}

	s := serve(t, Drain{Delay: delay, Grace: 50 * time.Millisecond}, hs)
	close(s.release)
	slow := make(chan error, 1)
	go func() { slow <- get("/slow") }()
	<-entered
	s.shutdown()
	s.notServing(t)
	if err := get("/ok"); err != nil {
		t.Fatalf("an HTTP request during the drain delay must be answered: %v", err)
	}
	s.returned(t, 5*time.Second)
	if err := <-slow; err == nil {
		t.Fatal("the HTTP request that outlived the grace period cannot have succeeded")
	}
	if err := get("/ok"); err == nil {
		t.Fatal("the HTTP server must be stopped when Serve returns")
	} else if errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the HTTP server must refuse, not hang: %v", err)
	}
}

// B555: a plugin's main calls Run, which drains on SIGTERM: health goes
// NOT_SERVING, the call in flight finishes, a new call is still answered
// during the delay, and Run returns nil.
func TestRunDrainsOnSIGTERM(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &blocking{entered: make(chan struct{}, 8), release: make(chan struct{})}
	gs := grpc.NewServer()
	pluginv1.RegisterDetectorServer(gs, b)
	stopped := make(chan error, 1)
	go func() {
		stopped <- Drain{Delay: 300 * time.Millisecond, Grace: time.Minute}.Run("test-plugin", gs, lis)
	}()
	s := &served{blocking: b, addr: lis.Addr().String()}
	s.conn = s.dial(t)
	s.watch, err = healthpb.NewHealthClient(s.conn).Watch(context.Background(), &healthpb.HealthCheckRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if st, err := s.watch.Recv(); err != nil || st.GetStatus() != healthpb.HealthCheckResponse_SERVING {
		t.Fatalf("before SIGTERM: %v %v", st, err)
	}
	inflight := call(s.conn)
	<-b.entered
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	s.notServing(t)
	fresh := call(s.dial(t)) // a caller that resolved the pod late, during the delay
	<-b.entered
	close(b.release)
	for _, c := range []chan error{inflight, fresh} {
		if err := <-c; err != nil {
			t.Fatalf("a call during the drain must be answered: %v", err)
		}
	}
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after the drain")
	}
}

// A second SIGTERM ends a draining plugin at once, even with a call in
// flight that would hold it for the whole grace: Run is in a child process
// (this test binary again), as a signal's default action ends the process.
func TestRunEndsAtASecondSignal(t *testing.T) {
	if os.Getenv("PLUGINSERVE_RUN_CHILD") == "1" {
		runChild()
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestRunEndsAtASecondSignal$") // #nosec G204,G702 -- this test binary
	cmd.Env = append(os.Environ(), "PLUGINSERVE_RUN_CHILD=1")
	out := &lockedBuffer{}
	cmd.Stderr = out
	ready, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	if _, err := ready.Read(make([]byte, 1)); err != nil { // the call is in flight
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	_ = cmd.Process.Signal(syscall.SIGTERM)
	deadline := time.After(5 * time.Second) // the grace is a minute
	for {
		select {
		case err := <-ended:
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGTERM || !strings.Contains(out.String(), "shutting down") {
				t.Fatalf("the second SIGTERM must end the drain: %v\n%s", err, out.String())
			}
			return
		case <-deadline:
			t.Fatalf("a second SIGTERM did not end the process during the grace:\n%s", out.String())
		case <-time.After(100 * time.Millisecond):
			if strings.Contains(out.String(), "shutting down") {
				_ = cmd.Process.Signal(syscall.SIGTERM) // the second one, until the first was handled
			}
		}
	}
}

// lockedBuffer is a child's stderr, written by exec's copy and read by the
// test.
type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// runChild serves a call that never ends under Run with a minute's grace,
// writes one byte to stdout once the call is in flight, and waits.
func runChild() {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		os.Exit(2)
	}
	b := &blocking{entered: make(chan struct{}, 1), release: make(chan struct{})}
	gs := grpc.NewServer()
	pluginv1.RegisterDetectorServer(gs, b)
	go func() { _ = Drain{Grace: time.Minute}.Run("child", gs, lis) }()
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		os.Exit(2)
	}
	call(conn)
	<-b.entered
	_, _ = os.Stdout.Write([]byte{1})
	select {}
}
