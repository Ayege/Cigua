package guardrails

import (
	"context"
	"net"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
)

// Serve serves srv and the gRPC health service on lis until ctx ends. It
// then reports NOT_SERVING, lets calls in flight finish for up to grace, and
// cuts what is left. opts are the server's options, such as TLS
// (pluginserve.Options).
func Serve(ctx context.Context, lis net.Listener, srv *Server, grace time.Duration, opts ...grpc.ServerOption) error {
	s := grpc.NewServer(opts...)
	pluginv1.RegisterDetectorServer(s, srv)
	hs := health.NewServer()
	healthpb.RegisterHealthServer(s, hs)
	served := make(chan error, 1)
	go func() { served <- s.Serve(lis) }()
	select {
	case err := <-served:
		return err
	case <-ctx.Done():
	}
	hs.Shutdown() // NOT_SERVING, before new calls are refused
	drained := make(chan struct{})
	go func() {
		s.GracefulStop()
		close(drained)
	}()
	select {
	case <-drained:
	case <-time.After(grace):
		s.Stop()
		<-drained
	}
	return <-served
}
