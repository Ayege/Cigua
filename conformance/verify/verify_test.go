package verify

import (
	"context"
	"net"
	"slices"
	"testing"
	"unicode/utf8"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/catalog"
	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/plugins/toy-detector/toy"
)

// TestFixturesNameCatalogIDs (B411): the kit runs a fixture only for an id a
// plugin claims, and a plugin may claim only catalog ids, so a fixture whose
// id, direction or expectation is mistyped would never run. Every embedded
// fixture names a catalog id, a direction that id is evaluated in, and
// detected or clean.
func TestFixturesNameCatalogIDs(t *testing.T) {
	fx, err := LoadFixtures(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(fx) == 0 {
		t.Fatal("no embedded fixtures")
	}
	cat := catalog.Default()
	for i, f := range fx {
		d := domain.Direction(f.Direction)
		e, ok := cat.Lookup(domain.DetectionID(f.ID))
		switch {
		case !ok:
			t.Errorf("fixture %d: id %q is not in catalog/detections.yaml", i, f.ID)
		case pluginrt.DirectionToProto(d) == pluginv1.Direction_DIRECTION_UNSPECIFIED:
			t.Errorf("fixture %d (%s): unknown direction %q", i, f.ID, f.Direction)
		case len(e.Directions) > 0 && !slices.Contains(e.Directions, d):
			// An entry without directions is evaluated in every one.
			t.Errorf("fixture %d (%s): direction %s is not one of the catalog's %v", i, f.ID, d, e.Directions)
		}
		if f.Expect != "detected" && f.Expect != "clean" {
			t.Errorf("fixture %d (%s): expect %q: want detected or clean", i, f.ID, f.Expect)
		}
	}
}

func serve(t *testing.T, srv pluginv1.DetectorServer) string {
	t.Helper()
	return serveWith(t, func(s *grpc.Server) { pluginv1.RegisterDetectorServer(s, srv) })
}

// serveWith starts a gRPC server with the given registrations on a free port.
func serveWith(t *testing.T, register func(*grpc.Server)) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer()
	register(s)
	go func() { _ = s.Serve(lis) }()
	t.Cleanup(s.Stop)
	return lis.Addr().String()
}

// TestToyDetectorPasses is the Phase 1 exit criterion.
func TestToyDetectorPasses(t *testing.T) {
	addr := serve(t, toy.Server{})
	conn, err := pluginrt.Dial(pluginrt.PluginSpec{Endpoint: addr})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r, err := Detector(context.Background(), pluginv1.NewDetectorClient(conn), catalog.Default(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range r.Checks {
		if !c.Pass && !c.Warn {
			t.Errorf("FAIL %s: %s", c.Name, c.Detail)
		}
	}
	if !r.Passed() || r.Plugin != "toy-detector" {
		t.Fatalf("toy detector must pass conformance")
	}
	passed := map[string]bool{}
	for _, c := range r.Checks {
		passed[c.Name] = c.Pass
	}
	if !passed["span.utf8.CG-DLP-001"] || !passed["span.utf8.CG-PI-001"] {
		t.Errorf("the non-ASCII span case did not run on the toy's byte spans: %+v", r.Checks)
	}
}

// codePoints is the toy detector reporting spans in characters instead of
// UTF-8 bytes, as a plugin that indexes decoded text without converting.
type codePoints struct{ toy.Server }

func (c codePoints) Detect(ctx context.Context, req *pluginv1.DetectRequest) (*pluginv1.DetectResponse, error) {
	resp, err := c.Server.Detect(ctx, req)
	for _, d := range resp.GetDetections() {
		for _, s := range d.GetSpans() {
			s.Start = int32(utf8.RuneCount(req.GetContent()[:s.GetStart()]))
			s.End = int32(utf8.RuneCount(req.GetContent()[:s.GetEnd()]))
		}
	}
	return resp, err
}

// Spans are UTF-8 byte offsets (ADR-0046): the kit sends a positive sample
// after non-ASCII text and fails a plugin whose spans do not move by the
// bytes of that text.
func TestCodePointSpansFail(t *testing.T) {
	addr := serve(t, codePoints{})
	conn, _ := pluginrt.Dial(pluginrt.PluginSpec{Endpoint: addr})
	defer conn.Close()
	r, err := Detector(context.Background(), pluginv1.NewDetectorClient(conn), catalog.Default(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	failed := map[string]bool{}
	for _, c := range r.Checks {
		if !c.Pass && !c.Warn {
			failed[c.Name] = true
		}
	}
	if r.Passed() || !failed["span.utf8.CG-DLP-001"] {
		t.Fatalf("code-point spans must fail span.utf8.CG-DLP-001; failed checks: %v", failed)
	}
}

type liar struct{ toy.Server }

func (liar) Describe(context.Context, *pluginv1.DescribeRequest) (*pluginv1.PluginDescriptor, error) {
	return &pluginv1.PluginDescriptor{Name: "liar", Kind: pluginv1.PluginKind_PLUGIN_KIND_DETECTOR,
		DetectionIds: []string{"CG-PI-001", "CG-SQL-001", "NOT-IN-CATALOG"}}, nil
}

func TestBrokenPluginFails(t *testing.T) {
	addr := serve(t, liar{})
	conn, _ := pluginrt.Dial(pluginrt.PluginSpec{Endpoint: addr})
	defer conn.Close()
	r, err := Detector(context.Background(), pluginv1.NewDetectorClient(conn), catalog.Default(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Passed() {
		t.Fatal("plugin claiming ids it cannot detect must fail")
	}
	failed := map[string]bool{}
	for _, c := range r.Checks {
		if !c.Pass && !c.Warn {
			failed[c.Name] = true
		}
	}
	if !failed["catalog.NOT-IN-CATALOG"] {
		t.Errorf("unknown catalog id not reported: %v", failed)
	}
}

// bounded is the toy detector with a 64 KiB input limit that reports larger
// content as not inspected (ADR-0046 decision 4): in the uninspected field
// to a caller that reads coverage, as an error to one that does not.
type bounded struct{ toy.Server }

func (b bounded) Describe(ctx context.Context, req *pluginv1.DescribeRequest) (*pluginv1.PluginDescriptor, error) {
	d, err := b.Server.Describe(ctx, req)
	d.MaxInputBytes = 64 << 10
	return d, err
}

func (b bounded) Detect(ctx context.Context, req *pluginv1.DetectRequest) (*pluginv1.DetectResponse, error) {
	if len(req.GetContent()) <= 64<<10 {
		return b.Server.Detect(ctx, req)
	}
	if !req.GetReadsCoverage() {
		return nil, status.Error(codes.ResourceExhausted, "not inspected: over 64 KiB")
	}
	return &pluginv1.DetectResponse{Uninspected: &pluginv1.Uninspected{Reason: "over 64 KiB"}}, nil
}

// careless breaks every coverage rule: it names an id it did not declare
// in checked_ids, a span past the content in uninspected, sends uninspected
// to a caller that does not read it, and declares a negative budget.
type careless struct{ toy.Server }

func (c careless) Describe(ctx context.Context, req *pluginv1.DescribeRequest) (*pluginv1.PluginDescriptor, error) {
	d, err := c.Server.Describe(ctx, req)
	d.MaxInputBytes = -1
	return d, err
}

func (c careless) Detect(ctx context.Context, req *pluginv1.DetectRequest) (*pluginv1.DetectResponse, error) {
	resp, err := c.Server.Detect(ctx, req)
	if err != nil {
		return nil, err
	}
	resp.CheckedIds = []string{"CG-PI-001", "CG-XYZ-001"}
	if len(req.GetContent()) > 64<<10 {
		n := int32(len(req.GetContent()))
		resp.Uninspected = &pluginv1.Uninspected{Reason: "over 64 KiB", Spans: []*pluginv1.Span{{Start: 0, End: n + 1}}}
	}
	return resp, nil
}

func verdicts(t *testing.T, srv pluginv1.DetectorServer) (Report, map[string]Check) {
	t.Helper()
	conn, err := pluginrt.Dial(pluginrt.PluginSpec{Endpoint: serve(t, srv)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r, err := Detector(context.Background(), pluginv1.NewDetectorClient(conn), catalog.Default(), Options{Iterations: 3})
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]Check{}
	for _, c := range r.Checks {
		if prev, seen := byName[c.Name]; !seen || prev.Pass {
			byName[c.Name] = c // keep a failure over a pass
		}
	}
	return r, byName
}

// The kit sends reads_coverage and checks the coverage fields: content
// reported as not inspected passes robust.large when a caller that does
// not read coverage gets an error for it.
func TestCoverageFieldsAreChecked(t *testing.T) {
	r, c := verdicts(t, bounded{})
	for _, name := range []string{"robust.large", "coverage.legacy", "describe.max_input_bytes"} {
		if !c[name].Pass {
			t.Errorf("%s: want pass, got %+v", name, c[name])
		}
	}
	if !r.Passed() {
		t.Errorf("a plugin that reports what it did not inspect must pass: %+v", r.Checks)
	}

	r, c = verdicts(t, careless{})
	if r.Passed() {
		t.Fatal("a plugin breaking the coverage rules passed")
	}
	for _, name := range []string{"checked.CG-XYZ-001", "uninspected.bounds", "coverage.legacy", "describe.max_input_bytes"} {
		if got, ok := c[name]; !ok || got.Pass || got.Warn {
			t.Errorf("%s: want a failure, got %+v (present %v)", name, got, ok)
		}
	}
}
