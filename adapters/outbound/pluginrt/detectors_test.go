package pluginrt

import (
	"context"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/core/domain"
)

type stub struct {
	pluginv1.UnimplementedDetectorServer
}

func (stub) Describe(context.Context, *pluginv1.DescribeRequest) (*pluginv1.PluginDescriptor, error) {
	return &pluginv1.PluginDescriptor{Name: "s", DetectionIds: []string{"CG-PI-001"}}, nil
}

func (stub) Detect(context.Context, *pluginv1.DetectRequest) (*pluginv1.DetectResponse, error) {
	return &pluginv1.DetectResponse{Detections: []*pluginv1.Detection{{DetectionId: "CG-PI-001", Score: 0.9}}}, nil
}

func TestDetectorStartsLateIsDescribedLater(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := lis.Addr().String()
	_ = lis.Close() // nothing listens yet
	g, err := NewGRPCDetectors(context.Background(), []PluginSpec{{Name: "late", Endpoint: addr}})
	if err != nil {
		t.Fatalf("guard must start without its detectors: %v", err)
	}
	defer g.Close()
	if g.Ready() || len(g.Detectors()) != 1 {
		t.Fatal("unreachable detector must be listed but not ready")
	}
	if _, err := g.Detect(context.Background(), "late", domain.Content{}); err == nil {
		t.Fatal("calls to an unready detector must fail (failure mode applies)")
	}
	lis, err = net.Listen("tcp", addr)
	if err != nil {
		t.Skip("port reused by another process")
	}
	s := grpc.NewServer()
	pluginv1.RegisterDetectorServer(s, stub{})
	go func() { _ = s.Serve(lis) }()
	defer s.Stop()
	deadline := time.Now().Add(15 * time.Second)
	for !g.Ready() && time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
	}
	if !g.Ready() || g.Detectors()[0].Detections[0] != "CG-PI-001" {
		t.Fatal("detector was not described after it came up")
	}
}

func TestDescribeNameReturnsThePluginsOwnName(t *testing.T) {
	addr := serve(t, func(s *grpc.Server) { pluginv1.RegisterDetectorServer(s, stub{}) })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	name, err := DescribeName(ctx, PluginSpec{Endpoint: addr})
	if err != nil || name != "s" {
		t.Fatalf("DescribeName = %q, %v; want the name from Describe", name, err)
	}
	if _, err := DescribeName(ctx, PluginSpec{Endpoint: "127.0.0.1:1"}); err == nil {
		t.Fatal("an unreachable plugin must be an error, not an empty name")
	}
}

// The index's admission reaches the guard's refs before and after Describe,
// and a probe's answer.
func TestDetectorRefsCarryAdmission(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer()
	pluginv1.RegisterDetectorServer(s, stub{})
	go func() { _ = s.Serve(lis) }()
	defer s.Stop()
	sp := PluginSpec{Name: "mine", Kind: "Detector", Endpoint: lis.Addr().String(), NotAdmitted: NotInIndex}
	g, err := NewGRPCDetectors(context.Background(), []PluginSpec{sp})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if r := g.Detectors()[0]; r.NotAdmitted != NotInIndex {
		t.Fatalf("ref: %+v", r)
	}
	ref, err := ProbeDetector(context.Background(), sp)
	if err != nil || ref.NotAdmitted != NotInIndex {
		t.Fatalf("probe: %+v, %v", ref, err)
	}
}
