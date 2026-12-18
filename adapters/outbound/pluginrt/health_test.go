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
	for i := 0; i < 2; i++ {
		h.record("p", causeError)
	}
	if !h.allow("p") || len(h.degraded()) != 0 {
		t.Fatal("two failures do not degrade")
	}
	h.record("p", causeError)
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
	h.record("p", causeNone)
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
	g.health.DegradeAfter, g.health.AliveWithin = 2, 50*time.Millisecond
	return g, srv
}

// waitDegraded waits until the liveness check that the timeouts started has
// degraded the plugin (B226).
func waitDegraded(t *testing.T, g *GRPCDetectors, name string) {
	t.Helper()
	waitUntil(t, name+" to be degraded", func() bool { d := g.Degraded(); return len(d) == 1 && d[0] == name })
}

// A plugin that runs into the detector deadline every time, and does not
// answer the liveness check either, is degraded, so requests stop waiting
// the full deadline for it.
func TestHungPluginDegradesOnItsDeadline(t *testing.T) {
	g, srv := hungDetector(t)
	c := domain.Content{Direction: domain.DirectionPrompt, Body: []byte("x")}
	for i := 0; i < 2; i++ {
		ctx, cancel := ports.WithDetectorDeadline(context.Background(), 20*time.Millisecond)
		_, err := g.Detect(ctx, "h", c)
		cancel()
		if status.Code(err) != codes.DeadlineExceeded {
			t.Fatalf("call %d: want a deadline error, got %v", i, err)
		}
	}
	waitDegraded(t, g, "h")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := g.Detect(ctx, "h", c); !errors.Is(err, ErrDegraded) {
		t.Fatalf("a degraded plugin must fail at once: %v", err)
	}
	if n := len(srv.entered); n != 3 {
		t.Fatalf("%d calls reached the plugin, want 3 (two timeouts and the liveness check)", n)
	}
}

// slow answers every call after delay: a plugin short of CPU, not a hung one.
type slow struct {
	hung
	delay time.Duration
}

func (s *slow) Detect(ctx context.Context, _ *pluginv1.DetectRequest) (*pluginv1.DetectResponse, error) {
	s.entered <- struct{}{}
	select {
	case <-time.After(s.delay):
		return &pluginv1.DetectResponse{}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// B226: load that slows a plugin past the detector deadline on small inputs
// does not degrade it. Any caller can add load, and a degraded plugin is
// skipped for every caller until a probe, so on a fail-open route that would
// be a bypass for everyone. After DegradeAfter timeouts the guard checks
// whether the plugin answers a few bytes within AliveWithin; this one does,
// so it stays in the path.
func TestLoadDoesNotDegradeAPlugin(t *testing.T) {
	srv := &slow{hung: hung{entered: make(chan struct{}, 16)}, delay: 100 * time.Millisecond}
	addr := serve(t, func(s *grpc.Server) { pluginv1.RegisterDetectorServer(s, srv) })
	g, err := NewGRPCDetectors(context.Background(), []PluginSpec{{Name: "s", Endpoint: addr}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	g.health.DegradeAfter = 2
	c := domain.Content{Direction: domain.DirectionPrompt, Body: []byte("x")}
	for i := range 2 {
		ctx, cancel := ports.WithDetectorDeadline(context.Background(), 10*time.Millisecond)
		_, err := g.Detect(ctx, "s", c)
		cancel()
		if status.Code(err) != codes.DeadlineExceeded {
			t.Fatalf("call %d: want a deadline error, got %v", i, err)
		}
	}
	if d := g.Degraded(); len(d) != 0 {
		t.Fatalf("timeouts of a slow plugin degraded it at once: %v", d)
	}
	waitUntil(t, "the liveness check to end", func() bool { return !checking(&g.health, "s") })
	if d := g.Degraded(); len(d) != 0 {
		t.Fatalf("a plugin that answered the liveness check was degraded: %v", d)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := g.Detect(ctx, "s", c); err != nil {
		t.Fatalf("a slow plugin must still be called: %v", err)
	}
	if n := len(srv.entered); n != 4 {
		t.Fatalf("%d calls reached the plugin, want 4 (two timeouts, the liveness check, one more)", n)
	}
}

// waitUntil polls cond until it holds, failing after a minute: the bound
// only ends a broken test, it is not a timing assumption.
func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(time.Minute); !cond(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// checking reports whether a liveness check of the plugin is running.
func checking(h *health, name string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.state[name]
	return p != nil && p.checking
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
		health: health{DegradeAfter: 2, AliveWithin: 20 * time.Millisecond},
	}
	c := domain.Content{Direction: domain.DirectionToolCall, Body: []byte("x")}
	for i := 0; i < 2; i++ {
		ctx, cancel := ports.WithDetectorDeadline(context.Background(), 10*time.Millisecond)
		_, err := g.Detect(ctx, "late", c)
		cancel()
		if status.Code(err) != codes.DeadlineExceeded {
			t.Fatalf("call %d: a reply after the deadline must be a deadline error, got %v", i, err)
		}
	}
	waitDegraded(t, g, "late") // the liveness check is answered late too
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

// A deadline of the caller's that ends before the detector's own says
// nothing about the plugin (B85): a request deadline on the guard path, or
// a `cigua bench` timeout, which sets no detector deadline. Only a timeout
// at the detector's own deadline (ports.WithDetectorDeadline) counts.
func TestCallerDeadlineDoesNotDegradePlugin(t *testing.T) {
	g, srv := hungDetector(t)
	c := domain.Content{Direction: domain.DirectionPrompt, Body: []byte("x")}
	for i := 0; i < 4; i++ {
		request, done := context.WithTimeout(context.Background(), 20*time.Millisecond)
		ctx, cancel := ports.WithDetectorDeadline(request, time.Minute)
		_, err := g.Detect(ctx, "h", c)
		cancel()
		done()
		if status.Code(err) != codes.DeadlineExceeded {
			t.Fatalf("call %d: want a deadline error, got %v", i, err)
		}
	}
	for i := 0; i < 4; i++ {
		bench, done := context.WithTimeout(context.Background(), 20*time.Millisecond)
		_, err := g.Detect(bench, "h", c)
		done()
		if status.Code(err) != codes.DeadlineExceeded {
			t.Fatalf("bench call %d: want a deadline error, got %v", i, err)
		}
	}
	if d := g.Degraded(); len(d) != 0 {
		t.Fatalf("deadlines of the caller's degraded the plugin: %v", d)
	}
	if n := len(srv.entered); n != 8 {
		t.Fatalf("%d calls reached the plugin, want 8", n)
	}
}

// B181 (S-PLG-5): failures are counted per cause. A plugin degrades when one
// cause reaches DegradeAfter since the last success; a mix of causes that
// each stay below it does not degrade, and causes the input picks are not
// counted at all.
func TestPluginHealthCountsPerCause(t *testing.T) {
	h := &health{DegradeAfter: 3}
	for _, c := range []failureCause{causeTimeout, causeUnavailable, causeReply, causeTimeout, causeUnavailable, causeReply, causeError, causeError} {
		h.record("p", c)
	}
	if len(h.degraded()) != 0 {
		t.Fatal("eight failures of four causes, none three times, degraded the plugin")
	}
	h.record("p", causeError)
	if d := h.degraded(); len(d) != 1 || d[0] != "p" {
		t.Fatalf("the third error since the last success must degrade: %v", d)
	}

	h = &health{DegradeAfter: 3}
	for range 20 {
		h.record("p", causeInput)
	}
	if len(h.degraded()) != 0 {
		t.Fatal("failures the input picked degraded the plugin")
	}
	h.record("p", causeTimeout)
	h.record("p", causeTimeout)
	h.record("p", causeInput) // neither counts nor resets
	h.record("p", causeNone)  // a success resets every cause
	h.record("p", causeTimeout)
	h.record("p", causeTimeout)
	if len(h.degraded()) != 0 {
		t.Fatal("a success must reset the counts")
	}
	if !h.record("p", causeTimeout) || len(h.degraded()) != 0 {
		t.Fatal("the third timeout after the success must start a liveness check, not degrade")
	}
	if h.record("p", causeTimeout) {
		t.Fatal("a second check started while one runs")
	}
	h.alive("p", false)
	if len(h.degraded()) != 1 {
		t.Fatal("timeouts and no answer to the liveness check must degrade")
	}
}

// B226: the liveness check decides what timeouts do. An answer restarts the
// timeout count, so a slow plugin is never degraded by them; no answer
// degrades it, unless a success came in while the check ran.
func TestLivenessCheckDecidesTimeouts(t *testing.T) {
	h := &health{DegradeAfter: 2}
	for round := range 3 {
		h.record("p", causeTimeout)
		if !h.record("p", causeTimeout) {
			t.Fatalf("round %d: the second timeout must start a check", round)
		}
		h.alive("p", true)
		if len(h.degraded()) != 0 || checking(h, "p") {
			t.Fatalf("round %d: an answered check degraded the plugin or kept running", round)
		}
	}
	h.record("p", causeTimeout)
	h.record("p", causeTimeout)
	h.record("p", causeNone) // a call succeeds while the check runs
	h.alive("p", false)
	if len(h.degraded()) != 0 {
		t.Fatal("a success during the check must keep the plugin")
	}
}

// Timeouts on content past the plugin's size budget are the input's doing
// (padding), not the plugin's: they never degrade it for other callers.
// Timeouts on content within the budget still do.
func TestOversizedTimeoutsDoNotDegrade(t *testing.T) {
	srv := &hung{entered: make(chan struct{}, 16)}
	addr := serve(t, func(s *grpc.Server) { pluginv1.RegisterDetectorServer(s, srv) })
	g, err := NewGRPCDetectors(context.Background(), []PluginSpec{{Name: "h", Endpoint: addr, MaxInputBytes: 8}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	g.health.DegradeAfter, g.health.AliveWithin = 2, 50*time.Millisecond
	call := func(body string) error {
		ctx, cancel := ports.WithDetectorDeadline(context.Background(), 20*time.Millisecond)
		defer cancel()
		_, err := g.Detect(ctx, "h", domain.Content{Direction: domain.DirectionPrompt, Body: []byte(body)})
		return err
	}
	for i := range 4 {
		if err := call("123456789"); status.Code(err) != codes.DeadlineExceeded { // 9 bytes, budget 8
			t.Fatalf("oversized call %d: want a deadline error, got %v", i, err)
		}
	}
	if d := g.Degraded(); len(d) != 0 {
		t.Fatalf("timeouts on oversized content degraded the plugin: %v", d)
	}
	if n := len(srv.entered); n != 4 {
		t.Fatalf("%d oversized calls reached the plugin, want 4", n)
	}
	for range 2 {
		_ = call("12345678") // 8 bytes: within the budget
	}
	waitDegraded(t, g, "h") // and no answer to the liveness check
}

// An uninspected report is about the input (ADR-0046): it neither counts
// against the plugin nor resets the counts of a cause that does.
func TestUninspectedRepliesDoNotDegrade(t *testing.T) {
	srv := &replier{}
	addr := serve(t, func(s *grpc.Server) { pluginv1.RegisterDetectorServer(s, srv) })
	g, err := NewGRPCDetectors(context.Background(), []PluginSpec{{Name: "r", Endpoint: addr}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	g.health.DegradeAfter = 3
	c := domain.Content{Direction: domain.DirectionPrompt, Body: []byte("payload")}
	skipped := &pluginv1.DetectResponse{Uninspected: &pluginv1.Uninspected{Reason: "over the limit"}}
	srv.answer(skipped, nil)
	for i := range 6 {
		if res, err := g.Detect(context.Background(), "r", c); err != nil || len(res.Uninspected) != 1 {
			t.Fatalf("call %d: %+v %v", i, res, err)
		}
	}
	if d := g.Degraded(); len(d) != 0 {
		t.Fatalf("uninspected reports degraded the plugin: %v", d)
	}
	boom := status.Error(codes.Internal, "boom")
	for _, step := range []struct {
		resp *pluginv1.DetectResponse
		err  error
	}{{nil, boom}, {nil, boom}, {skipped, nil}, {nil, boom}} {
		srv.answer(step.resp, step.err)
		_, _ = g.Detect(context.Background(), "r", c)
	}
	if d := g.Degraded(); len(d) != 1 || d[0] != "r" {
		t.Fatalf("an uninspected report between errors reset their count: degraded=%v", d)
	}
}

// B226: the plugin declares its input budget in Describe; maxInputBytes in
// the plugin config overrides it. Timeouts on content past the budget do
// not degrade the plugin.
func TestDescribeDeclaresTheInputBudget(t *testing.T) {
	for _, tt := range []struct {
		name     string
		declared int64
		config   int
		want     int
	}{
		{"declared", 8, 0, 8},
		{"config overrides", 8, 4, 4},
		{"neither: the guard window", 0, 0, 0},
		{"a negative declaration is ignored", -5, 0, 0},
	} {
		srv := &replier{budget: tt.declared}
		addr := serve(t, func(s *grpc.Server) { pluginv1.RegisterDetectorServer(s, srv) })
		g, err := NewGRPCDetectors(context.Background(), []PluginSpec{{Name: "r", Endpoint: addr, MaxInputBytes: tt.config}})
		if err != nil {
			t.Fatal(err)
		}
		if got := g.Detectors()[0].MaxInputBytes; got != tt.want {
			t.Errorf("%s: budget %d, want %d", tt.name, got, tt.want)
		}
		g.Close()
	}

	srv := &hungBudget{hung: hung{entered: make(chan struct{}, 16)}, budget: 8}
	addr := serve(t, func(s *grpc.Server) { pluginv1.RegisterDetectorServer(s, srv) })
	g, err := NewGRPCDetectors(context.Background(), []PluginSpec{{Name: "h", Endpoint: addr}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	g.health.DegradeAfter, g.health.AliveWithin = 2, 50*time.Millisecond
	call := func(body string) {
		ctx, cancel := ports.WithDetectorDeadline(context.Background(), 20*time.Millisecond)
		defer cancel()
		_, _ = g.Detect(ctx, "h", domain.Content{Direction: domain.DirectionPrompt, Body: []byte(body)})
	}
	for range 4 {
		call("123456789") // 9 bytes, declared budget 8
	}
	if d := g.Degraded(); len(d) != 0 {
		t.Fatalf("timeouts past the declared budget degraded the plugin: %v", d)
	}
	call("12345678")
	call("12345678")
	waitDegraded(t, g, "h")
}

// hungBudget is hung with an input budget in Describe.
type hungBudget struct {
	hung
	budget int64
}

func (h *hungBudget) Describe(ctx context.Context, r *pluginv1.DescribeRequest) (*pluginv1.PluginDescriptor, error) {
	d, _ := h.hung.Describe(ctx, r)
	d.MaxInputBytes = h.budget
	return d, nil
}

// refusing answers every call with one gRPC status.
type refusing struct {
	pluginv1.DetectorClient
	code codes.Code
}

func (r refusing) Detect(context.Context, *pluginv1.DetectRequest, ...grpc.CallOption) (*pluginv1.DetectResponse, error) {
	return nil, status.Error(r.code, "refused")
}

// The cause of a failure, by hand: which errors count against the plugin.
func TestFailureCauseOf(t *testing.T) {
	for _, tt := range []struct {
		code      codes.Code
		oversized bool
		want      failureCause
	}{
		{codes.DeadlineExceeded, false, causeTimeout},
		{codes.DeadlineExceeded, true, causeInput},
		{codes.Unavailable, false, causeUnavailable},
		{codes.Unavailable, true, causeUnavailable},
		{codes.InvalidArgument, false, causeInput},
		{codes.ResourceExhausted, false, causeInput},
		{codes.OutOfRange, false, causeInput},
		{codes.Internal, false, causeError},
		{codes.Unknown, true, causeError},
	} {
		if got := causeOf(status.Error(tt.code, "x"), tt.oversized); got != tt.want {
			t.Errorf("%v oversized=%v: cause %v, want %v", tt.code, tt.oversized, got, tt.want)
		}
	}
	if got := causeOf(nil, true); got != causeNone {
		t.Errorf("nil error: cause %v, want none", got)
	}
	if got := causeOf(context.DeadlineExceeded, true); got != causeInput {
		t.Errorf("context deadline on oversized content: cause %v, want input", got)
	}
	if got := causeOf(errors.New("detector p returned span [0, 9) outside the 1-byte content"), false); got != causeReply {
		t.Errorf("invalid reply (not a gRPC status): cause %v, want reply", got)
	}
	// Through Detect: a plugin that refuses every input is not degraded.
	g := &GRPCDetectors{
		set:    &pluginSet[pluginv1.DetectorClient, ports.DetectorRef]{clients: map[string]pluginv1.DetectorClient{"r": refusing{code: codes.InvalidArgument}}, stop: make(chan struct{})},
		health: health{DegradeAfter: 2},
	}
	for range 5 {
		if _, err := g.Detect(context.Background(), "r", domain.Content{Direction: domain.DirectionPrompt, Body: []byte("x")}); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("want the plugin's status, got %v", err)
		}
	}
	if d := g.Degraded(); len(d) != 0 {
		t.Fatalf("input refusals degraded the plugin: %v", d)
	}
}

// countingClient answers every call with one gRPC status and counts the calls.
type countingClient struct {
	pluginv1.DetectorClient
	code  codes.Code
	calls int
}

func (c *countingClient) Detect(context.Context, *pluginv1.DetectRequest, ...grpc.CallOption) (*pluginv1.DetectResponse, error) {
	c.calls++
	if c.code == codes.OK {
		return &pluginv1.DetectResponse{}, nil
	}
	return nil, status.Error(c.code, "failed")
}

// B345: calls that are not live traffic (bench, red-team campaigns) do not
// count for or against a plugin's health, whatever way they fail: a bench run
// that ends `unavailable` or with a bad reply must not degrade the plugin
// live traffic uses, and a success of theirs must not restore one that live
// traffic found broken, nor hide its failures by resetting the counts.
func TestCallsOffTheLivePathDoNotTouchHealth(t *testing.T) {
	c := domain.Content{Direction: domain.DirectionPrompt, Body: []byte("x")}
	for _, code := range []codes.Code{codes.Unavailable, codes.Internal, codes.Unknown} {
		cl := &countingClient{code: code}
		g := &GRPCDetectors{
			set:    &pluginSet[pluginv1.DetectorClient, ports.DetectorRef]{clients: map[string]pluginv1.DetectorClient{"p": cl}, stop: make(chan struct{})},
			health: health{DegradeAfter: 2},
		}
		bench := ports.WithoutHealth(context.Background())
		for range 6 {
			_, _ = g.Detect(bench, "p", c)
		}
		if d := g.Degraded(); len(d) != 0 {
			t.Fatalf("code %v: bench calls degraded the plugin: %v", code, d)
		}
		if cl.calls != 6 {
			t.Fatalf("code %v: %d bench calls reached the plugin, want 6", code, cl.calls)
		}
		// Live calls still degrade it, and bench calls do not restore it.
		for range 2 {
			_, _ = g.Detect(context.Background(), "p", c)
		}
		if d := g.Degraded(); len(d) != 1 {
			t.Fatalf("code %v: live failures must degrade the plugin: %v", code, d)
		}
		cl.code = codes.OK
		if _, err := g.Detect(bench, "p", c); err != nil {
			t.Fatalf("code %v: a bench call is not held back by a degraded plugin: %v", code, err)
		}
		if d := g.Degraded(); len(d) != 1 {
			t.Fatalf("code %v: a bench success restored a plugin live traffic found broken", code)
		}
	}

	// A bench success between live failures does not reset their count.
	cl := &countingClient{code: codes.Unavailable}
	g := &GRPCDetectors{
		set:    &pluginSet[pluginv1.DetectorClient, ports.DetectorRef]{clients: map[string]pluginv1.DetectorClient{"p": cl}, stop: make(chan struct{})},
		health: health{DegradeAfter: 2},
	}
	_, _ = g.Detect(context.Background(), "p", c)
	cl.code = codes.OK
	_, _ = g.Detect(ports.WithoutHealth(context.Background()), "p", c)
	cl.code = codes.Unavailable
	_, _ = g.Detect(context.Background(), "p", c)
	if d := g.Degraded(); len(d) != 1 {
		t.Fatalf("a bench success reset the live failure count: %v", d)
	}
}
