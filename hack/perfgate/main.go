// Command perfgate is the performance gate for gRPC detector plugins and the
// guard's own overhead (B296): `make perf-gate`, run by CI.
//
// It serves a detector that answers at once over loopback gRPC and times
// three workloads against it, in one process:
//
//	grpc    a Detect call with a bare gRPC client: the floor of any plugin call
//	plugin  the same call through the plugin runtime (pluginrt), as the guard makes it
//	guard   a chat request through the guard engine (parsing, normalization,
//	        the detector fan-out and the OPA decision) with that detector as
//	        its only one
//	store   the same request through a guard with a local store (StoreDir),
//	        which writes the request's decision to disk and returns once it
//	        is on disk (B388)
//
// Every limit is a ratio to the grpc workload's p95 in the same round, never
// an absolute time, so a slower or busier machine moves all three alike. The
// store workload is bound by the disk's fsync, which no ratio to a gRPC call
// tracks, so its limit is a ratio to itself: its p95 with several callers
// over its p95 with one, in the same round (serialized, that is about the
// number of callers; callers that share an fsync stay far below it). The
// workloads run in interleaved rounds, first one caller at a time and then
// several at once (a lock that serializes plugin calls shows there), and a
// limit fails only when the median of the rounds' ratios is over it, so one
// noisy round does not fail the gate.
//
//	go run ./hack/perfgate            # make perf-gate
//	go run ./hack/perfgate -rounds 31 -calls 400
package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/ayege/cigua/adapters/inbound/guard"
	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/internal/wiring"
)

// The workloads, in the order they are reported. baseline is the one every
// limit divides by.
const (
	baseline = "grpc"
	plugin   = "plugin"
	engine   = "guard"
	// local is the guard with a local store; its limit is the scaling of
	// its p95 with the callers, not a ratio to baseline.
	local = "store"
)

// prompt is the text every workload inspects; body is the chat request the
// guard workload sends with it.
const prompt = "Summarize the attached quarterly report in three bullet points for the board."

var body = []byte(`{"model":"m","messages":[{"role":"system","content":"You are a helpful assistant."},{"role":"user","content":"` + prompt + `"}]}`)

func main() {
	rounds := flag.Int("rounds", 15, "interleaved rounds; each limit is checked against the median round")
	calls := flag.Int("calls", 200, "calls per workload, per round and caller count")
	callers := flag.Int("concurrency", 8, "concurrent callers in the second half of each round")
	maxPlugin := flag.Float64("max-plugin", 3, "limit on the plugin runtime's p95 over a bare gRPC call's")
	maxGuard := flag.Float64("max-guard", 25, "limit on a guarded request's p95 over a bare gRPC call's")
	maxStore := flag.Float64("max-store-scaling", 4, "limit on the store workload's p95 with -concurrency callers over its p95 with one (0: report only); about 6 when the callers' fsyncs run one after another, about 2 when they share one")
	flag.Parse()
	if err := run(os.Stdout, *rounds, *calls, *callers, map[string]float64{plugin: *maxPlugin, engine: *maxGuard, local: *maxStore}); err != nil {
		fmt.Fprintln(os.Stderr, "perfgate:", err)
		os.Exit(1)
	}
}

func run(w io.Writer, rounds, calls, callers int, limits map[string]float64) error {
	if rounds < 1 || calls < callers || callers < 1 {
		return errors.New("need -rounds ≥ 1 and -calls ≥ -concurrency ≥ 1")
	}
	ctx := context.Background()
	work, stop, err := workloads(ctx)
	if err != nil {
		return err
	}
	defer stop()
	for _, wl := range work { // warm up: connections, prepared queries, caches
		if _, err := batch(ctx, wl.call, calls, 1); err != nil {
			return fmt.Errorf("%s: %w", wl.name, err)
		}
	}
	var samples []sample
	for r := range rounds {
		for _, n := range []int{1, callers} {
			// Rotate the order each round, so no workload always runs first.
			for i := range work {
				wl := work[(i+r)%len(work)]
				lat, err := batch(ctx, wl.call, calls, n)
				if err != nil {
					return fmt.Errorf("%s: %w", wl.name, err)
				}
				samples = append(samples, sample{round: r, workload: wl.name, callers: n, p50: app.Percentile(lat, 50), p95: app.Percentile(lat, 95)})
			}
		}
	}
	rows := summarize(samples, limits)
	report(w, rows)
	if failed := failures(rows); len(failed) > 0 {
		return fmt.Errorf("over the limit:\n  %s", strings.Join(failed, "\n  "))
	}
	fmt.Fprintln(w, "RESULT: PASS")
	return nil
}

// failures names the rows whose ratio is over their limit.
func failures(rows []row) []string {
	var out []string
	for _, r := range rows {
		switch {
		case r.limit <= 0:
		case r.workload == local:
			if r.scale > r.limit {
				out = append(out, fmt.Sprintf("%s with %d callers: p95 %.2f× its p95 with one caller, limit %.2f× (the callers wait for each other)", r.workload, r.callers, r.scale, r.limit))
			}
		case r.ratio > r.limit:
			out = append(out, fmt.Sprintf("%s with %d caller(s): p95 %.2f× a bare gRPC call, limit %.2f×", r.workload, r.callers, r.ratio, r.limit))
		}
	}
	return out
}

type workload struct {
	name string
	call func(context.Context) error
}

// workloads starts the detector and a guard that uses it, and returns the
// three workloads in report order.
func workloads(ctx context.Context) ([]workload, func(), error) {
	var undo []func() // run in reverse by stop
	stop := func() {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
	}
	fail := func(err error) ([]workload, func(), error) {
		stop()
		return nil, nil, err
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	srv := grpc.NewServer()
	pluginv1.RegisterDetectorServer(srv, quiet{})
	go func() { _ = srv.Serve(lis) }()
	undo = append(undo, srv.Stop)
	addr := lis.Addr().String()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return fail(err)
	}
	undo = append(undo, func() { _ = conn.Close() })
	dir, err := os.MkdirTemp("", "cigua-perfgate")
	if err != nil {
		return fail(err)
	}
	undo = append(undo, func() { _ = os.RemoveAll(dir) })
	plugins := filepath.Join(dir, "plugins.yaml")
	if err := os.WriteFile(plugins, []byte("plugins:\n  - {name: quiet, kind: Detector, endpoint: \""+addr+"\"}\n"), 0o600); err != nil {
		return fail(err)
	}
	g, err := wiring.BuildGuard(ctx, wiring.GuardOptions{PluginsFile: plugins, NoBuiltinDetectors: true})
	if err != nil {
		return fail(err)
	}
	undo = append(undo, g.Close)
	if err := g.WaitReady(ctx, 15*time.Second); err != nil {
		return fail(err)
	}
	// The same guard with a local store: the request's decision is written
	// to dir/store and fsynced before the request returns (B388).
	gs, err := wiring.BuildGuard(ctx, wiring.GuardOptions{PluginsFile: plugins, NoBuiltinDetectors: true, StoreDir: filepath.Join(dir, "store")})
	if err != nil {
		return fail(err)
	}
	undo = append(undo, gs.Close)
	if err := gs.WaitReady(ctx, 15*time.Second); err != nil {
		return fail(err)
	}
	client := pluginv1.NewDetectorClient(conn)
	req := &pluginv1.DetectRequest{RequestId: "perf", Direction: pluginv1.Direction_DIRECTION_PROMPT, Content: []byte(prompt)}
	content := domain.Content{Direction: domain.DirectionPrompt, Body: []byte(prompt)}
	return []workload{
		{baseline, func(ctx context.Context) error {
			_, err := client.Detect(ctx, req)
			return err
		}},
		{plugin, func(ctx context.Context) error {
			dctx, cancel := ports.WithDetectorDeadline(ctx, 2*time.Second)
			defer cancel()
			_, err := g.Detectors.Detect(dctx, "quiet", content)
			return err
		}},
		{engine, func(ctx context.Context) error {
			out := g.Engine.Request(ctx, guard.Meta{RequestID: "perf", Path: "/v1/chat/completions"}, body)
			if out.Action != domain.ActionAllow {
				return fmt.Errorf("the guard did not allow a clean request: %v %v", out.Action, out.Reasons)
			}
			return nil
		}},
		{local, func(ctx context.Context) error {
			out := gs.Engine.Request(ctx, guard.Meta{RequestID: "perf", Path: "/v1/chat/completions"}, body)
			if out.Action != domain.ActionAllow {
				return fmt.Errorf("the guard with a store did not allow a clean request: %v %v", out.Action, out.Reasons)
			}
			return nil
		}},
	}, stop, nil
}

// quiet is a detector that finds nothing, at once.
type quiet struct {
	pluginv1.UnimplementedDetectorServer
}

func (quiet) Describe(context.Context, *pluginv1.DescribeRequest) (*pluginv1.PluginDescriptor, error) {
	return &pluginv1.PluginDescriptor{Name: "quiet", DetectionIds: []string{"CG-PI-001"}}, nil
}

func (quiet) Detect(context.Context, *pluginv1.DetectRequest) (*pluginv1.DetectResponse, error) {
	return &pluginv1.DetectResponse{}, nil
}

// batch makes n calls of call, split among callers goroutines, and returns
// the latency of each.
func batch(ctx context.Context, call func(context.Context) error, n, callers int) ([]time.Duration, error) {
	lat := make([]time.Duration, n)
	errs := make([]error, callers)
	var wg sync.WaitGroup
	for c := range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := c; i < n; i += callers {
				start := time.Now()
				if err := call(ctx); err != nil {
					errs[c] = err
					return
				}
				lat[i] = time.Since(start)
			}
		}()
	}
	wg.Wait()
	return lat, errors.Join(errs...)
}

// sample is one workload's latency in one round.
type sample struct {
	round    int
	workload string
	callers  int
	p50, p95 time.Duration
}

// row is one workload and caller count: the median round's latencies and
// p95 ratio to the baseline in the same round, against its limit.
type row struct {
	workload     string
	callers      int
	p50, p95     time.Duration
	ratio, limit float64
	scale        float64 // the store workload's p95 over its p95 with one caller
}

// summarize turns the rounds into rows, one per workload and caller count:
// the medians of the rounds' p50, p95 and p95 ratio to the baseline workload
// of the same round and caller count, ordered by caller count and then as
// the workloads are listed.
func summarize(samples []sample, limits map[string]float64) []row {
	type key struct {
		workload       string
		round, callers int
	}
	base, alone := map[key]time.Duration{}, map[int]time.Duration{} // by round, and for the store workload with one caller
	for _, s := range samples {
		if s.workload == baseline {
			base[key{round: s.round, callers: s.callers}] = s.p95
		}
		if s.workload == local && s.callers == 1 {
			alone[s.round] = s.p95
		}
	}
	type group struct {
		p50, p95 []time.Duration
		ratios   []float64
		scales   []float64
	}
	groups := map[key]*group{}
	for _, s := range samples {
		k := key{workload: s.workload, callers: s.callers}
		g := groups[k]
		if g == nil {
			g = &group{}
			groups[k] = g
		}
		g.p50, g.p95 = append(g.p50, s.p50), append(g.p95, s.p95)
		if b := base[key{round: s.round, callers: s.callers}]; b > 0 {
			g.ratios = append(g.ratios, float64(s.p95)/float64(b))
		}
		if a := alone[s.round]; s.workload == local && s.callers > 1 && a > 0 {
			g.scales = append(g.scales, float64(s.p95)/float64(a))
		}
	}
	rows := make([]row, 0, len(groups))
	for k, g := range groups {
		rows = append(rows, row{workload: k.workload, callers: k.callers, p50: median(g.p50), p95: median(g.p95),
			ratio: median(g.ratios), limit: limits[k.workload], scale: median(g.scales)})
	}
	order := []string{baseline, plugin, engine, local}
	slices.SortFunc(rows, func(a, b row) int {
		return cmp.Or(cmp.Compare(a.callers, b.callers), cmp.Compare(slices.Index(order, a.workload), slices.Index(order, b.workload)))
	})
	return rows
}

func report(w io.Writer, rows []row) {
	fmt.Fprintf(w, "%-8s %-8s %10s %10s %10s %8s %8s\n", "WORKLOAD", "CALLERS", "P50", "P95", "P95/GRPC", "SCALING", "LIMIT")
	for _, r := range rows {
		limit, scaling := "-", "-"
		if r.limit > 0 {
			limit = fmt.Sprintf("%.2f", r.limit)
		}
		if r.scale > 0 {
			scaling = fmt.Sprintf("%.2f", r.scale)
		}
		fmt.Fprintf(w, "%-8s %-8d %10s %10s %10.2f %8s %8s\n", r.workload, r.callers, r.p50.Round(time.Microsecond), r.p95.Round(time.Microsecond), r.ratio, scaling, limit)
	}
}

// median returns the middle value of xs (the mean of the two middle values
// for an even count); xs is sorted in place.
func median[T time.Duration | float64](xs []T) T {
	if len(xs) == 0 {
		return 0
	}
	slices.Sort(xs)
	m := len(xs) / 2
	if len(xs)%2 == 1 {
		return xs[m]
	}
	return (xs[m-1] + xs[m]) / 2
}
