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

// Drain is how Serve stops once its context ends. It reports NOT_SERVING
// and keeps answering calls for Delay, while callers that read health and
// endpoint updates in flight move new calls elsewhere. Then it refuses new
// calls, ends the health Watch streams, and lets the calls in flight finish
// for up to Grace before it cuts them.
type Drain struct {
	Delay, Grace time.Duration
}

// Serve serves srv and the gRPC health service on lis until ctx ends, then
// stops as d says. opts are the server's options, such as TLS
// (pluginserve.Options).
func Serve(ctx context.Context, lis net.Listener, srv *Server, d Drain, opts ...grpc.ServerOption) error {
	s := grpc.NewServer(opts...)
	pluginv1.RegisterDetectorServer(s, srv)
	hs := health.NewServer()
	endWatches := make(chan struct{})
	healthpb.RegisterHealthServer(s, watchUntil{hs, endWatches})
	served := make(chan error, 1)
	go func() { served <- s.Serve(lis) }()
	select {
	case err := <-served:
		return err
	case <-ctx.Done():
	}
	hs.Shutdown() // NOT_SERVING, while calls are still answered
	delay := time.NewTimer(d.Delay)
	defer delay.Stop()
	select {
	case err := <-served:
		return err
	case <-delay.C:
	}
	// A Watch stream never ends on its own, and GracefulStop waits for
	// every stream: without this the shutdown would always take Grace.
	close(endWatches)
	drained := make(chan struct{})
	go func() {
		s.GracefulStop()
		close(drained)
	}()
	grace := time.NewTimer(d.Grace)
	defer grace.Stop()
	select {
	case <-drained:
	case <-grace.C:
		s.Stop()
		<-drained
	}
	return <-served
}

// watchUntil is the health service with Watch streams that end when end is
// closed.
type watchUntil struct {
	*health.Server
	end <-chan struct{}
}

func (w watchUntil) Watch(req *healthpb.HealthCheckRequest, stream healthpb.Health_WatchServer) error {
	ctx, cancel := context.WithCancel(stream.Context())
	defer cancel()
	go func() {
		select {
		case <-w.end:
			cancel()
		case <-ctx.Done():
		}
	}()
	return w.Server.Watch(req, watchStream{stream, ctx})
}

// watchStream is a Watch stream whose context also ends with the server.
type watchStream struct {
	healthpb.Health_WatchServer
	ctx context.Context
}

func (s watchStream) Context() context.Context { return s.ctx }
