package pluginrt

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// rolling is a detector whose answer to Describe is set by the test, like a
// plugin that a helm upgrade rolls to another version.
type rolling struct {
	pluginv1.UnimplementedDetectorServer
	desc atomic.Pointer[pluginv1.PluginDescriptor]
}

func (r *rolling) set(version string, ids ...string) {
	r.desc.Store(&pluginv1.PluginDescriptor{Name: "r", Version: version, DetectionIds: ids})
}

func (r *rolling) Describe(context.Context, *pluginv1.DescribeRequest) (*pluginv1.PluginDescriptor, error) {
	return r.desc.Load(), nil
}

func (r *rolling) Detect(_ context.Context, _ *pluginv1.DetectRequest) (*pluginv1.DetectResponse, error) {
	var out []*pluginv1.Detection
	for _, id := range r.desc.Load().GetDetectionIds() {
		out = append(out, &pluginv1.Detection{DetectionId: id, Score: 0.9})
	}
	return &pluginv1.DetectResponse{Detections: out}, nil
}

// offLive is the context of the calls that wait for a restarted plugin. They
// are outside plugin health: a call that reaches the plugin while it is down
// would count against it, and after five the plugin is degraded for 30
// seconds, longer than these tests wait (the first run on a GitHub runner,
// 2026-12-18, where the reconnect is slower than on a laptop).
var offLive = ports.WithoutHealth(context.Background())

// listenAt serves r on addr (a free port when addr is empty) and returns the
// address and a function that stops the server.
func listenAt(t *testing.T, addr string, r *rolling) (string, func()) {
	t.Helper()
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("address reused by another process: %v", err)
	}
	s := grpc.NewServer()
	pluginv1.RegisterDetectorServer(s, r)
	go func() { _ = s.Serve(lis) }()
	t.Cleanup(s.Stop)
	return lis.Addr().String(), s.Stop
}

// fastDescribe makes the describe loops quick for a test and puts the
// timings back after it.
func fastDescribe(t *testing.T, retry, refresh, gap time.Duration) {
	t.Helper()
	r0, f0, g0 := describeRetry, describeRefresh, describeMinGap
	describeRetry, describeRefresh, describeMinGap = retry, refresh, gap
	t.Cleanup(func() { describeRetry, describeRefresh, describeMinGap = r0, f0, g0 })
}

func eventually(t *testing.T, what string, within time.Duration, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(within); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("not within %s: %s", within, what)
}

func idsOf(g *GRPCDetectors, name string) map[domain.DetectionID]bool {
	out := map[domain.DetectionID]bool{}
	for _, id := range g.ref(name).Detections {
		out[id] = true
	}
	return out
}

func newRolling(t *testing.T, r *rolling) (*GRPCDetectors, string, func()) {
	t.Helper()
	addr, stop := listenAt(t, "", r)
	g, err := NewGRPCDetectors(context.Background(), []PluginSpec{{Name: "r", Endpoint: addr}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	return g, addr, stop
}

// A plugin that restarts as a version that drops an id is described again:
// the dropped id no longer counts as declared, and the generation changes so
// `detector: auto` is resolved again (B576).
func TestDetectorRestartedWithoutAnIdIsDescribedAgain(t *testing.T) {
	fastDescribe(t, 200*time.Millisecond, time.Hour, 0)
	logs := captureLogs(t)
	old := &rolling{}
	old.set("1.0.0", "CG-PI-001", "CG-PI-002")
	g, addr, stop := newRolling(t, old)
	gen := g.Generation()
	stop()
	next := &rolling{}
	next.set("2.0.0", "CG-PI-001")
	listenAt(t, addr, next)
	eventually(t, "the new version is described", 20*time.Second, func() bool { return g.ref("r").Version == "2.0.0" })
	if ids := idsOf(g, "r"); ids["CG-PI-002"] || !ids["CG-PI-001"] {
		t.Fatalf("ids after the upgrade = %v, want only CG-PI-001", ids)
	}
	if g.Generation() == gen {
		t.Fatal("the generation did not change, so `detector: auto` would stay pinned to the old version")
	}
	// The shrink is not silent: the log names the ids before and after.
	if out := logs.String(); !strings.Contains(out, "its answer changed") || !strings.Contains(out, "CG-PI-002") || !strings.Contains(out, "2.0.0") {
		t.Fatalf("the change was not logged with what changed:\n%s", out)
	}
}

// captureLogs sends the default logger to a buffer while a test runs.
func captureLogs(t *testing.T) *lockedBuffer {
	t.Helper()
	b := &lockedBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(b, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return b
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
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

// An id that the new version adds is declared after the restart: a reply that
// reports it is valid, and not the failure that undeclared ids are.
func TestDetectorRestartedWithAnIdIsDescribedAgain(t *testing.T) {
	fastDescribe(t, 200*time.Millisecond, time.Hour, 0)
	old := &rolling{}
	old.set("1.0.0", "CG-PI-001")
	g, addr, stop := newRolling(t, old)
	stop()
	next := &rolling{}
	next.set("2.0.0", "CG-PI-001", "CG-PI-003")
	listenAt(t, addr, next)
	eventually(t, "the new id is declared", 20*time.Second, func() bool { return idsOf(g, "r")["CG-PI-003"] })
	var res []string
	eventually(t, "a call that reports the new id validates", 20*time.Second, func() bool {
		r, err := g.Detect(offLive, "r", domain.Content{Body: []byte("x")})
		res = res[:0]
		for _, d := range r.Detections {
			res = append(res, string(d.ID))
		}
		return err == nil && len(res) == 2
	})
}

// With no restart at all, the slow timer notices a plugin that answers
// differently.
func TestDetectorIsDescribedOnTheSlowTimer(t *testing.T) {
	fastDescribe(t, time.Hour, 200*time.Millisecond, 0)
	r := &rolling{}
	r.set("1.0.0", "CG-PI-001")
	g, _, _ := newRolling(t, r)
	gen := g.Generation()
	r.set("1.0.1", "CG-PI-001")
	eventually(t, "the timer describes it again", 10*time.Second, func() bool { return g.ref("r").Version == "1.0.1" })
	if g.Generation() == gen {
		t.Fatal("generation did not change")
	}
	// The same answer again changes nothing: the generation is not a clock.
	gen = g.Generation()
	time.Sleep(700 * time.Millisecond)
	if g.Generation() != gen {
		t.Fatal("a Describe answer that did not change bumped the generation")
	}
}

// A plugin that restarts in a loop must not make the guard resolve
// `detector: auto` on every request: a plugin that has answered is described
// at most once per describeMinGap.
func TestDetectorRestartsAreDebounced(t *testing.T) {
	fastDescribe(t, time.Hour, time.Hour, time.Hour)
	r := &rolling{}
	r.set("1.0.0", "CG-PI-001")
	g, addr, stop := newRolling(t, r)
	gen := g.Generation()
	for _, v := range []string{"1.0.1", "1.0.2", "1.0.3"} {
		stop()
		next := &rolling{}
		next.set(v, "CG-PI-001")
		_, stop = listenAt(t, addr, next)
		// Use the plugin so its connection comes back.
		eventually(t, "the plugin answers calls again", 20*time.Second, func() bool {
			_, err := g.Detect(offLive, "r", domain.Content{Body: []byte("x")})
			return err == nil
		})
	}
	time.Sleep(time.Second)
	if g.Generation() != gen || g.ref("r").Version != "1.0.0" {
		t.Fatalf("three restarts changed the generation within the minimum gap (version %s)", g.ref("r").Version)
	}
}

// An answer with no detection id is no answer, as at start: a plugin that
// has declared ids keeps them, and one that never has stays not ready.
func TestDetectorEmptyDescribeIsNotAccepted(t *testing.T) {
	fastDescribe(t, 100*time.Millisecond, 100*time.Millisecond, 0)
	r := &rolling{}
	r.set("1.0.0", "CG-PI-001")
	g, _, _ := newRolling(t, r)
	r.set("2.0.0") // names no id
	time.Sleep(600 * time.Millisecond)
	if ref := g.ref("r"); ref.Version != "1.0.0" || len(ref.Detections) != 1 {
		t.Fatalf("an answer with no id replaced the ref: %+v", ref)
	}
	if !g.Ready() {
		t.Fatal("a plugin that answered once must stay ready")
	}

	empty := &rolling{}
	empty.set("1.0.0")
	g2, _, _ := newRolling(t, empty)
	if g2.Ready() {
		t.Fatal("a plugin that names no id must not be ready")
	}
	empty.set("1.0.0", "CG-PI-001")
	eventually(t, "the plugin is ready once it names an id", 10*time.Second, g2.Ready)
}
