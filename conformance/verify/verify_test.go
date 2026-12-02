package verify

import (
	"context"
	"net"
	"testing"

	"google.golang.org/grpc"

	"github.com/thureon/thureon/adapters/outbound/pluginrt"
	"github.com/thureon/thureon/catalog"
	pluginv1 "github.com/thureon/thureon/contracts/gen/go/thureon/plugin/v1"
	"github.com/thureon/thureon/plugins/toy-detector/toy"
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
}

type liar struct{ toy.Server }

func (liar) Describe(context.Context, *pluginv1.DescribeRequest) (*pluginv1.PluginDescriptor, error) {
	return &pluginv1.PluginDescriptor{Name: "liar", Kind: pluginv1.PluginKind_PLUGIN_KIND_DETECTOR,
		DetectionIds: []string{"TH-PI-001", "TH-SQL-001", "NOT-IN-CATALOG"}}, nil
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
