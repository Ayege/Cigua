package wiring

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"

	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/core/domain"
)

// Chaos modes for one real gRPC detector (Phase 14: failure modes hold under
// plugin slowness, errors and crashes).
const (
	modeOK int32 = iota
	modeSlow
	modeError
)

type chaosDetector struct {
	pluginv1.UnimplementedDetectorServer
	mode *atomic.Int32
}

func (chaosDetector) Describe(context.Context, *pluginv1.DescribeRequest) (*pluginv1.PluginDescriptor, error) {
	return &pluginv1.PluginDescriptor{Name: "chaos", DetectionIds: []string{"CG-PI-001"}}, nil
}

func (d chaosDetector) Detect(ctx context.Context, _ *pluginv1.DetectRequest) (*pluginv1.DetectResponse, error) {
	switch d.mode.Load() {
	case modeSlow:
		select { // far past the guard's deadline
		case <-time.After(5 * time.Second):
		case <-ctx.Done():
		}
		return &pluginv1.DetectResponse{}, nil
	case modeError:
		return nil, errors.New("chaos: internal error")
	}
	return &pluginv1.DetectResponse{Detections: []*pluginv1.Detection{{DetectionId: "CG-PI-001", Score: 0.99}}}, nil
}

func serveChaos(t *testing.T, addr string, mode *atomic.Int32) *grpc.Server {
	t.Helper()
	var lis net.Listener
	var err error
	for i := 0; i < 50; i++ { // the port may linger briefly after a stop
		if lis, err = net.Listen("tcp", addr); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Skipf("cannot listen on %s again: %v", addr, err)
	}
	s := grpc.NewServer()
	pluginv1.RegisterDetectorServer(s, chaosDetector{mode: mode})
	go func() { _ = s.Serve(lis) }()
	return s
}

// The guard must keep answering, within a bound, whatever its detector does:
// tool calls fail closed (block), chat fails open (not blocked, the failure
// recorded), and detection resumes once the detector is back.
func TestChaosDetectorFailureModesHold(t *testing.T) {
	if testing.Short() {
		t.Skip("chaos test")
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := lis.Addr().String()
	_ = lis.Close()
	mode := &atomic.Int32{}
	srv := serveChaos(t, addr, mode)
	defer func() { srv.Stop() }()

	plugins := filepath.Join(t.TempDir(), "plugins.yaml")
	_ = os.WriteFile(plugins, []byte("plugins:\n  - {name: chaos, kind: Detector, endpoint: \""+addr+"\"}\n"), 0o600)
	g, err := BuildGuard(context.Background(), GuardOptions{PluginsFile: plugins, NoBuiltinDetectors: true})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	dets := g.Detectors.(*pluginrt.GRPCDetectors)
	clock := &skewClock{}
	dets.SetClock(clock)
	if err := g.WaitReady(context.Background(), 15*time.Second); err != nil {
		t.Fatal(err)
	}
	prof := g.Engine.Route("").Profile
	// Every failing inspection must end within this bound (the 200 ms
	// detector deadline plus policy evaluation, with slack for CI).
	const bound = 2 * time.Second

	inspect := func(dir domain.Direction) (domain.Verdict, time.Duration) {
		t.Helper()
		start := time.Now()
		v, err := g.Inspect.Inspect(context.Background(), prof, domain.Content{Direction: dir, Body: []byte(`{"name":"shell","arguments":{"cmd":"ls"}}`)})
		if err != nil {
			t.Fatalf("%s: inspect error %v (the guard must decide, not error)", dir, err)
		}
		return v, time.Since(start)
	}
	failing := func(phase string) {
		t.Helper()
		for i := 0; i < 8; i++ { // past the 5-failure degrade threshold too
			tool, d1 := inspect(domain.DirectionToolCall)
			chat, d2 := inspect(domain.DirectionPrompt)
			if tool.Action != domain.ActionBlock {
				t.Fatalf("%s #%d: tool call with a failed detector must block, got %v (%v)", phase, i, tool.Action, tool.Reasons)
			}
			if chat.Action == domain.ActionBlock {
				t.Fatalf("%s #%d: chat must fail open, got block (%v)", phase, i, chat.Reasons)
			}
			if d1 > bound || d2 > bound {
				t.Fatalf("%s #%d: inspection took %v / %v, over %v", phase, i, d1, d2, bound)
			}
		}
	}

	if v, _ := inspect(domain.DirectionPrompt); len(v.Detections) == 0 {
		t.Fatalf("healthy detector must report: %+v", v)
	}

	mode.Store(modeSlow)
	failing("slow")
	// Many concurrent requests against a slow detector must not pile up.
	var wg sync.WaitGroup
	var over atomic.Int32
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			if _, err := g.Inspect.Inspect(context.Background(), prof, domain.Content{Direction: domain.DirectionToolCall, Body: []byte("x")}); err != nil || time.Since(start) > bound {
				over.Add(1)
			}
		}()
	}
	wg.Wait()
	if over.Load() != 0 {
		t.Fatalf("%d of 40 concurrent inspections erred or exceeded %v", over.Load(), bound)
	}

	mode.Store(modeError)
	failing("error")

	srv.Stop() // crash: the process is gone
	failing("crashed")

	mode.Store(modeOK)
	srv = serveChaos(t, addr, mode) // restart on the same address
	restarted := time.Now()
	defer func() { t.Logf("detection resumed %v after the restart", time.Since(restarted)) }()
	// A degraded detector is probed once per ProbeEvery (30 s, ADR-0019).
	// Waiting for that on the wall clock failed under load (B240): a probe
	// that came before gRPC had reconnected put the next one 30 s later.
	// Each attempt moves the probe clock on by ProbeEvery, so every attempt
	// is a probe, and the wait is only for the connection.
	deadline := time.Now().Add(45 * time.Second)
	for {
		clock.skip(30 * time.Second)
		v, _ := inspect(domain.DirectionPrompt)
		if len(v.Detections) > 0 && len(v.FailedDetectors) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("detection did not resume after the detector came back: %+v", v)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// skewClock is the wall clock plus a skew that skip moves on.
type skewClock struct{ skew atomic.Int64 }

func (c *skewClock) Now() time.Time       { return time.Now().Add(time.Duration(c.skew.Load())) }
func (c *skewClock) skip(d time.Duration) { c.skew.Add(int64(d)) }

// B393: WaitReady waits for every detector plugin to describe itself, and
// names the ones that did not within the time given. The guard's built-in
// detectors are ready from the start and do not hold it up.
func TestGuardWaitReadyNamesTheWaitingPlugins(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := lis.Addr().String()
	_ = lis.Close() // nothing listens there
	plugins := filepath.Join(t.TempDir(), "plugins.yaml")
	if err := os.WriteFile(plugins, []byte("plugins:\n  - {name: absent, kind: Detector, endpoint: \""+addr+"\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := BuildGuard(context.Background(), GuardOptions{PluginsFile: plugins})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	start := time.Now()
	err = g.WaitReady(context.Background(), 200*time.Millisecond)
	if err == nil || err.Error() != "detector plugins not ready after 200ms: absent" || time.Since(start) > 5*time.Second {
		t.Fatalf("err = %v after %s", err, time.Since(start))
	}
	none, err := BuildGuard(context.Background(), GuardOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer none.Close()
	if err := none.WaitReady(context.Background(), time.Millisecond); err != nil {
		t.Fatalf("no plugins: %v", err)
	}
}
