package wiring

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"

	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/adapters/outbound/store"
	"github.com/ayege/cigua/catalog"
	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// B260: the guard resolves `detector: auto` when it loads profiles, from
// the running detectors and the Bench scorecards, and again on a reload.
func TestGuardResolvesDetectorAuto(t *testing.T) {
	ctx := context.Background()
	dir, cards := t.TempDir(), t.TempDir()
	write := func(action string) {
		y := "apiVersion: cigua.dev/v1beta1\nkind: SecurityProfile\nmetadata:\n  name: default\nspec:\n  defaultAction: " + action +
			"\n  detectorTimeoutMs: 50\n  detections:\n  - {id: CG-CODE-001, detector: auto}\n"
		if err := os.WriteFile(filepath.Join(dir, "p.yaml"), []byte(y), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("block")
	sc := domain.Scorecard{Detector: app.DetectorCodeSafety, Version: "0.1.0", Suite: "builtins-seed", P95: time.Millisecond,
		Detections: []domain.DetectionScore{{ID: "CG-CODE-001", F1: 1, Recall: 1}}}
	if err := (store.Scorecards{Dir: cards}).Put(ctx, sc); err != nil {
		t.Fatal(err)
	}
	plugins := filepath.Join(t.TempDir(), "plugins.yaml")
	if err := os.WriteFile(plugins, []byte("plugins: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := BuildGuard(ctx, GuardOptions{ConfigDir: dir, PluginsFile: plugins, ScorecardDir: cards})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if r := g.Engine.Route("").Profile.Rule("CG-CODE-001"); r.Detector != app.DetectorCodeSafety {
		t.Fatalf("at start: %+v, want detector %s", r, app.DetectorCodeSafety)
	}
	write("flag")
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(filepath.Join(dir, "p.yaml"), future, future)
	if changed, err := g.Reload(); err != nil || !changed {
		t.Fatalf("reload: changed=%v err=%v", changed, err)
	}
	if p := g.Engine.Route("").Profile; p.DefaultAction != domain.ActionFlag || p.Rule("CG-CODE-001").Detector != app.DetectorCodeSafety {
		t.Fatalf("after a reload: %+v", p)
	}
}

// lateDetector is a plugin that implements CG-CODE-001.
type lateDetector struct {
	pluginv1.UnimplementedDetectorServer
}

func (lateDetector) Describe(context.Context, *pluginv1.DescribeRequest) (*pluginv1.PluginDescriptor, error) {
	return &pluginv1.PluginDescriptor{Name: "late", Version: "1.0.0", DetectionIds: []string{"CG-CODE-001"}}, nil
}

func (lateDetector) Detect(context.Context, *pluginv1.DetectRequest) (*pluginv1.DetectResponse, error) {
	return &pluginv1.DetectResponse{}, nil
}

// autoGuard builds a guard whose default profile asks for `detector: auto`
// on CG-CODE-001, with the built-in code-safety detector measured on its own
// (internal) suite, and a plugin "late" at addr.
func autoGuard(t *testing.T, addr string) (g *Guard, cards string) {
	t.Helper()
	return autoGuardReg(t, addr, nil)
}

// autoGuardReg is autoGuard with its metrics on reg.
func autoGuardReg(t *testing.T, addr string, reg prometheus.Registerer) (g *Guard, cards string) {
	t.Helper()
	ctx := context.Background()
	dir, cards := t.TempDir(), t.TempDir()
	y := "apiVersion: cigua.dev/v1beta1\nkind: SecurityProfile\nmetadata:\n  name: default\nspec:\n  detectorTimeoutMs: 50\n  detections:\n  - {id: CG-CODE-001, detector: auto}\n"
	if err := os.WriteFile(filepath.Join(dir, "p.yaml"), []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	put := func(sc domain.Scorecard) {
		if err := (store.Scorecards{Dir: cards}).Put(ctx, sc); err != nil {
			t.Fatal(err)
		}
	}
	put(domain.Scorecard{Detector: app.DetectorCodeSafety, Version: "0.1.0", Suite: "builtins-seed", P95: time.Millisecond,
		Detections: []domain.DetectionScore{{ID: "CG-CODE-001", F1: 1, Recall: 1}}})
	plugins := filepath.Join(t.TempDir(), "plugins.yaml")
	if err := os.WriteFile(plugins, []byte("plugins:\n  - {name: late, kind: Detector, endpoint: \""+addr+"\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := BuildGuard(ctx, GuardOptions{ConfigDir: dir, PluginsFile: plugins, ScorecardDir: cards, Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	return g, cards
}

func pinOf(g *Guard) string { return g.Engine.Route("").Profile.Rule("CG-CODE-001").Detector }

// lateScorecard is an external-suite scorecard for the plugin "late": it
// outranks the built-in detector's internal one.
var lateScorecard = domain.Scorecard{Detector: "late", Version: "1.0.0", Suite: "ext", P95: time.Millisecond,
	Detections: []domain.DetectionScore{{ID: "CG-CODE-001", F1: 1, Recall: 1}}}

// B489: a plugin that answers Describe only after the guard started is
// considered as soon as it answers, not at the next reload: `detector: auto`
// is resolved again for the detectors that run now.
func TestAutoIsResolvedAgainWhenAPluginDescribesLate(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := lis.Addr().String()
	_ = lis.Close() // nothing listens at start: the plugin is down
	g, cards := autoGuard(t, addr)
	if err := (store.Scorecards{Dir: cards}).Put(context.Background(), lateScorecard); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Reload(); err != nil { // the scorecard is read; the plugin is still down
		t.Fatal(err)
	}
	if got := pinOf(g); got != app.DetectorCodeSafety {
		t.Fatalf("with the plugin down: pinned to %q, want %s", got, app.DetectorCodeSafety)
	}
	lis, err = net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("the port was taken: %v", err)
	}
	s := grpc.NewServer()
	pluginv1.RegisterDetectorServer(s, lateDetector{})
	go func() { _ = s.Serve(lis) }()
	t.Cleanup(s.Stop)
	if err := g.WaitReady(context.Background(), 20*time.Second); err != nil {
		t.Fatal(err)
	}
	if got := pinOf(g); got != "late" {
		t.Fatalf("after the plugin described itself: pinned to %q, want late, with no reload", got)
	}
}

// B489: a scorecard that appears after start is read on the next reload,
// which its presence triggers (the scorecards are in the fingerprint), and
// `detector: auto` is resolved against it.
func TestAutoIsResolvedAgainWhenScorecardsChange(t *testing.T) {
	addr := serveDetector(t)
	g, cards := autoGuard(t, addr)
	if err := g.WaitReady(context.Background(), 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if changed, err := g.Reload(); err != nil || changed {
		t.Fatalf("nothing changed: changed=%v err=%v", changed, err)
	}
	if got := pinOf(g); got != app.DetectorCodeSafety {
		t.Fatalf("at start: pinned to %q, want %s", got, app.DetectorCodeSafety)
	}
	if err := (store.Scorecards{Dir: cards}).Put(context.Background(), lateScorecard); err != nil {
		t.Fatal(err)
	}
	if changed, err := g.Reload(); err != nil || !changed {
		t.Fatalf("a new scorecard is not a change: changed=%v err=%v", changed, err)
	}
	if got := pinOf(g); got != "late" {
		t.Fatalf("after the scorecard appeared: pinned to %q, want late", got)
	}
	// A scorecard that goes away is a change too: the choice falls back.
	if err := os.RemoveAll(cards); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cards, 0o750); err != nil {
		t.Fatal(err)
	}
	if changed, err := g.Reload(); err != nil || !changed {
		t.Fatalf("scorecards removed: changed=%v err=%v", changed, err)
	}
	if got := pinOf(g); got != domain.DetectorAuto {
		t.Fatalf("no scorecards: %q, want auto (every detector counts)", got)
	}
}

// serveDetector serves lateDetector on a free port.
func serveDetector(t *testing.T) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer()
	pluginv1.RegisterDetectorServer(s, lateDetector{})
	go func() { _ = s.Serve(lis) }()
	t.Cleanup(s.Stop)
	return lis.Addr().String()
}

// B489: requests resolve the selection of a new snapshot while reloads
// replace it. Run under -race (make test), it checks that the cached
// selection is shared without a data race, and that no request is handed a
// profile that is neither the old choice nor the new one. That a request
// takes its snapshot and selection once is Routes' doing (Engine.Resolve,
// B553); no interleaving forces it here.
func TestAutoSelectionIsOnePerCall(t *testing.T) {
	addr := serveDetector(t)
	g, cards := autoGuard(t, addr)
	if err := g.WaitReady(context.Background(), 10*time.Second); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	bad := make(chan string, 1)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				rt := g.Engine.Route("")
				if got := rt.Profile.Rule("CG-CODE-001").Detector; got != app.DetectorCodeSafety && got != "late" {
					select {
					case bad <- got:
					default:
					}
					return
				}
			}
		}()
	}
	for i := range 5 {
		sc := lateScorecard
		sc.Version = "1.0." + string(rune('0'+i))
		if err := (store.Scorecards{Dir: cards}).Put(context.Background(), sc); err != nil {
			t.Fatal(err)
		}
		if _, err := g.Reload(); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
	select {
	case got := <-bad:
		t.Fatalf("a request got a profile pinned to %q", got)
	default:
	}
}

// B489: a scorecards directory that does not exist, or cannot be read, is
// as no scorecards: the guard starts, reloads without error, and `auto`
// stays `auto` (every detector counts).
func TestAutoWithUnreadableScorecards(t *testing.T) {
	addr := serveDetector(t)
	g, cards := autoGuard(t, addr)
	if err := os.RemoveAll(cards); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Reload(); err != nil {
		t.Fatalf("a missing scorecards directory fails the reload: %v", err)
	}
	if got := pinOf(g); got != domain.DetectorAuto {
		t.Errorf("without scorecards: pinned to %q", got)
	}
	// A directory with a file that does not parse cannot be read: the
	// reload succeeds, nothing is measured (logged), and the next reload
	// after the file is fixed measures again.
	if err := os.MkdirAll(cards, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := (store.Scorecards{Dir: cards}).Put(context.Background(), domain.Scorecard{Detector: app.DetectorCodeSafety, Version: "0.1.0",
		Suite: "builtins-seed", P95: time.Millisecond, Detections: []domain.DetectionScore{{ID: "CG-CODE-001", F1: 1, Recall: 1}}}); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(cards, "broken@1.seed.yaml")
	if err := os.WriteFile(bad, []byte("detections: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Reload(); err != nil {
		t.Fatalf("an unreadable scorecard fails the reload: %v", err)
	}
	if got := pinOf(g); got != domain.DetectorAuto {
		t.Errorf("with an unreadable scorecard: pinned to %q", got)
	}
	if err := os.Remove(bad); err != nil {
		t.Fatal(err)
	}
	if changed, err := g.Reload(); err != nil || !changed {
		t.Fatalf("the fixed directory is not a change: changed=%v err=%v", changed, err)
	}
	if got := pinOf(g); got != app.DetectorCodeSafety {
		t.Errorf("after the file is fixed: pinned to %q", got)
	}
}

// logged captures what the guard logs while a test runs.
func logged(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&lockedWriter{w: &buf}, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

type lockedWriter struct {
	mu sync.Mutex
	w  *bytes.Buffer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// selected is the detector the gauge says `auto` chose for CG-CODE-001,
// "" when no series says so.
func selected(t *testing.T, reg *prometheus.Registry) []string {
	t.Helper()
	fams, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range fams {
		if f.GetName() != "cigua_detector_auto_selected" {
			continue
		}
		for _, m := range f.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			if m.GetGauge().GetValue() == 1 {
				out = append(out, labels["detection_id"]+"="+labels["detector"])
			}
		}
	}
	return out
}

// B488: the guard says what `detector: auto` chose, at load, at a reload,
// and when a plugin that describes itself later changes it; the gauge holds
// the choice in force and drops the one it replaced.
func TestAutoChoiceIsLoggedAndExported(t *testing.T) {
	buf := logged(t)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := lis.Addr().String()
	_ = lis.Close() // the plugin is down at start
	reg := prometheus.NewRegistry()
	g, cards := autoGuardReg(t, addr, reg)
	want := "CG-CODE-001=" + app.DetectorCodeSafety
	if got := selected(t, reg); len(got) != 1 || got[0] != want {
		t.Fatalf("at load the gauge says %v", got)
	}
	if out := buf.String(); !strings.Contains(out, "detector: auto resolved") || !strings.Contains(out, "why=load") {
		t.Fatalf("the load logged no choice:\n%s", out)
	}
	if err := (store.Scorecards{Dir: cards}).Put(context.Background(), lateScorecard); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Reload(); err != nil {
		t.Fatal(err)
	}
	if out := buf.String(); !strings.Contains(out, "why=reload") {
		t.Fatalf("the reload logged no choice:\n%s", out)
	}
	lis, err = net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("the port was taken: %v", err)
	}
	s := grpc.NewServer()
	pluginv1.RegisterDetectorServer(s, lateDetector{})
	go func() { _ = s.Serve(lis) }()
	t.Cleanup(s.Stop)
	if err := g.WaitReady(context.Background(), 20*time.Second); err != nil {
		t.Fatal(err)
	}
	pinOf(g) // the first request after the plugin answered resolves again
	if got := selected(t, reg); len(got) != 1 || got[0] != "CG-CODE-001=late" {
		t.Fatalf("after the plugin described itself the gauge says %v, want only CG-CODE-001=late", got)
	}
	out := buf.String()
	if !strings.Contains(out, "why=change") || !strings.Contains(out, "CG-CODE-001=late") {
		t.Fatalf("the change was not logged:\n%s", out)
	}
	// The same choice again is not logged again.
	n := strings.Count(out, "detector: auto resolved")
	pinOf(g)
	if strings.Count(buf.String(), "detector: auto resolved") != n {
		t.Fatal("a choice that did not change was logged again")
	}
}

// An id `auto` finds no measured detector for is exported as unresolved, so
// the operator sees every detector counts for it.
func TestAutoChoiceUnresolvedIsExported(t *testing.T) {
	reg := prometheus.NewRegistry()
	g, cards := autoGuardReg(t, serveDetector(t), reg)
	if err := os.RemoveAll(cards); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Reload(); err != nil {
		t.Fatal(err)
	}
	if got := selected(t, reg); len(got) != 1 || got[0] != "CG-CODE-001=unresolved" {
		t.Fatalf("with no scorecard the gauge says %v, want CG-CODE-001=unresolved", got)
	}
}

// The gauge's id label is bounded by the catalog: an id it does not hold is
// "other", so a profile cannot add series.
func TestAutoChoiceLabelsAreBounded(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := guard.NewMetrics(reg)
	r := &selectionReport{metrics: m, cat: catalog.Default()}
	r.set(map[domain.DetectionID][]string{"CG-CODE-001": {"a"}, "X-" + domain.DetectionID(strings.Repeat("z", 50)): {"b"}})
	got := selected(t, reg)
	sort.Strings(got)
	if len(got) != 2 || got[0] != "CG-CODE-001=a" || got[1] != "other=b" {
		t.Fatalf("gauge = %v, want the catalog id and other", got)
	}
}

type recordingPublisher struct {
	mu   sync.Mutex
	got  [][]ports.DetectorAnswer
	fail bool
}

func (r *recordingPublisher) Publish(_ context.Context, a []ports.DetectorAnswer) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, a)
	if r.fail {
		return errors.New("forbidden")
	}
	return nil
}

func (r *recordingPublisher) calls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.got)
}

// B575: a guard publishes the plugins that answered Describe, with what they
// declared and when; a plugin that has not answered is not published, and a
// publisher that fails is retried on the next tick without stopping the guard.
func TestGuardPublishesWhatItsPluginsAnswered(t *testing.T) {
	g, _ := autoGuard(t, serveDetector(t))
	if err := g.WaitReady(context.Background(), 10*time.Second); err != nil {
		t.Fatal(err)
	}
	pub := &recordingPublisher{fail: true}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { g.PublishPluginStatus(ctx, pub, 20*time.Millisecond); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for pub.calls() < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if pub.calls() < 3 {
		t.Fatalf("a failing publisher was tried %d times, want a retry on each tick", pub.calls())
	}
	a := pub.got[0]
	if len(a) != 1 || a[0].Ref.Name != "late" || a[0].Ref.Version != "1.0.0" || len(a[0].Ref.Detections) != 1 || time.Since(a[0].At) > time.Minute || a[0].At.IsZero() {
		t.Fatalf("published %+v", a)
	}
}

// A plugin that never answered is not published: there is nothing to claim.
func TestGuardDoesNotPublishAPluginThatNeverAnswered(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := lis.Addr().String()
	_ = lis.Close()
	g, _ := autoGuard(t, addr)
	pub := &recordingPublisher{}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	g.PublishPluginStatus(ctx, pub, 20*time.Millisecond)
	if pub.calls() != 0 {
		t.Fatalf("published %+v for a plugin that never answered", pub.got)
	}
}

// A request that began before a reload holds the older snapshot; when a
// plugin's answer changes it resolves that snapshot again, and its choice
// must not replace, in the gauge, the choice of the configuration in force
// (B488).
func TestAutoChoiceOfAReplacedSnapshotIsNotExported(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := lis.Addr().String()
	_ = lis.Close() // the plugin is down at start
	reg := prometheus.NewRegistry()
	g, cards := autoGuardReg(t, addr, reg)
	old := g.snap.Load()
	if err := (store.Scorecards{Dir: cards}).Put(context.Background(), lateScorecard); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Reload(); err != nil {
		t.Fatal(err)
	}
	if g.snap.Load() == old {
		t.Fatal("the reload kept the snapshot")
	}
	lis, err = net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("the port was taken: %v", err)
	}
	s := grpc.NewServer()
	pluginv1.RegisterDetectorServer(s, lateDetector{})
	go func() { _ = s.Serve(lis) }()
	t.Cleanup(s.Stop)
	if err := g.WaitReady(context.Background(), 20*time.Second); err != nil {
		t.Fatal(err)
	}
	pinOf(g)
	if got := selected(t, reg); len(got) != 1 || got[0] != "CG-CODE-001=late" {
		t.Fatalf("the configuration in force chose %v, want CG-CODE-001=late", got)
	}
	g.selection(old) // an in-flight request on the replaced snapshot
	if got := selected(t, reg); len(got) != 1 || got[0] != "CG-CODE-001=late" {
		t.Fatalf("the replaced snapshot's choice was exported: %v", got)
	}
}
