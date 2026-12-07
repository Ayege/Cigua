package verify

import (
	"context"
	"net"
	"testing"
	"unicode/utf8"

	"google.golang.org/grpc"

	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/catalog"
	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/plugins/toy-detector/toy"
)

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
	conn, err := pluginrt.Dial(addr, false)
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
	conn, _ := pluginrt.Dial(addr, false)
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
	conn, _ := pluginrt.Dial(addr, false)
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
