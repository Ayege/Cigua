package pluginrt

import (
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

func TestPluginHealth(t *testing.T) {
	now := time.Unix(0, 0)
	h := &health{DegradeAfter: 3, ProbeEvery: 10 * time.Second, now: func() time.Time { return now }}
	boom := errors.New("boom")
	for i := 0; i < 2; i++ {
		h.record("p", boom)
	}
	if !h.allow("p") || len(h.degraded()) != 0 {
		t.Fatal("two failures do not degrade")
	}
	h.record("p", boom)
	if h.allow("p") || h.degraded()[0] != "p" {
		t.Fatal("third failure degrades; calls stop")
	}
	now = now.Add(11 * time.Second)
	if !h.allow("p") {
		t.Fatal("one probe after ProbeEvery")
	}
	if h.allow("p") {
		t.Fatal("only one probe per interval")
	}
	h.record("p", nil)
	if !h.allow("p") || len(h.degraded()) != 0 {
		t.Fatal("a successful probe restores the plugin")
	}
}

// hung is a detector that never answers: it holds every call until the
// caller gives up.
type hung struct {
	pluginv1.UnimplementedDetectorServer
	entered chan struct{} // one value per call that reached the plugin
}

func (*hung) Describe(context.Context, *pluginv1.DescribeRequest) (*pluginv1.PluginDescriptor, error) {
	return &pluginv1.PluginDescriptor{Name: "h", Version: "1", DetectionIds: []string{"CG-PI-001"},
		Directions: []pluginv1.Direction{pluginv1.Direction_DIRECTION_PROMPT}}, nil
}

func (h *hung) Detect(ctx context.Context, _ *pluginv1.DetectRequest) (*pluginv1.DetectResponse, error) {
	h.entered <- struct{}{}
	<-ctx.Done()
	return nil, ctx.Err()
}

func hungDetector(t *testing.T) (*GRPCDetectors, *hung) {
	t.Helper()
	srv := &hung{entered: make(chan struct{}, 16)}
	addr := serve(t, func(s *grpc.Server) { pluginv1.RegisterDetectorServer(s, srv) })
	g, err := NewGRPCDetectors(context.Background(), []PluginSpec{{Name: "h", Endpoint: addr}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	g.health.DegradeAfter = 2
	return g, srv
}

// A plugin that runs into the detector deadline every time is degraded, so
// requests stop waiting the full deadline for it.
func TestHungPluginDegradesOnItsDeadline(t *testing.T) {
	g, srv := hungDetector(t)
	c := domain.Content{Direction: domain.DirectionPrompt, Body: []byte("x")}
	for i := 0; i < 2; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond) // the per-detector deadline
		_, err := g.Detect(ctx, "h", c)
		cancel()
		if status.Code(err) != codes.DeadlineExceeded {
			t.Fatalf("call %d: want a deadline error, got %v", i, err)
		}
	}
	if d := g.Degraded(); len(d) != 1 || d[0] != "h" {
		t.Fatalf("two deadline failures in a row left the plugin healthy: degraded=%v", d)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := g.Detect(ctx, "h", c); !errors.Is(err, ErrDegraded) {
		t.Fatalf("a degraded plugin must fail at once: %v", err)
	}
	if n := len(srv.entered); n != 2 {
		t.Fatalf("%d calls reached the plugin, want 2", n)
	}
}

// lateClient answers "nothing found" only once the call's deadline has
// passed, the way a plugin that gives up at its own deadline does when its
// reply wins the race against the caller's timer.
type lateClient struct{ pluginv1.DetectorClient }

func (lateClient) Detect(ctx context.Context, _ *pluginv1.DetectRequest, _ ...grpc.CallOption) (*pluginv1.DetectResponse, error) {
	dl, _ := ctx.Deadline()
	time.Sleep(time.Until(dl))
	return &pluginv1.DetectResponse{}, nil
}

// A reply that raced the deadline is a timeout, not a clean result, and
// counts against the plugin's health.
func TestReplyAfterDeadlineIsATimeout(t *testing.T) {
	g := &GRPCDetectors{
		set:    &pluginSet[pluginv1.DetectorClient, ports.DetectorRef]{clients: map[string]pluginv1.DetectorClient{"late": lateClient{}}, stop: make(chan struct{})},
		health: health{DegradeAfter: 2},
	}
	c := domain.Content{Direction: domain.DirectionToolCall, Body: []byte("x")}
	for i := 0; i < 2; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
		_, err := g.Detect(ctx, "late", c)
		cancel()
		if status.Code(err) != codes.DeadlineExceeded {
			t.Fatalf("call %d: a reply after the deadline must be a deadline error, got %v", i, err)
		}
	}
	if d := g.Degraded(); len(d) != 1 || d[0] != "late" {
		t.Fatalf("late replies left the plugin healthy: degraded=%v", d)
	}
}

// A call the caller cancelled (the client went away) says nothing about the
// plugin, also when the call carries a detector deadline.
func TestCallerCancellationDoesNotDegradePlugin(t *testing.T) {
	g, srv := hungDetector(t)
	c := domain.Content{Direction: domain.DirectionPrompt, Body: []byte("x")}
	for i := 0; i < 4; i++ {
		request, gone := context.WithCancel(context.Background())
		ctx, cancel := context.WithTimeout(request, time.Minute)
		go func() {
			<-srv.entered
			gone()
		}()
		_, err := g.Detect(ctx, "h", c)
		cancel()
		if status.Code(err) != codes.Canceled {
			t.Fatalf("call %d: want a cancellation, got %v", i, err)
		}
	}
	if d := g.Degraded(); len(d) != 0 {
		t.Fatalf("cancelled calls degraded the plugin: %v", d)
	}
}
