package pluginserve

import (
	"context"
	"flag"
	"log"
	"net"
	"net/http"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

// Drain stops a gRPC server, and the HTTP servers beside it, so that a
// rollout or a node drain does not turn calls into errors (B99, B352, B555).
// Every Go plugin, the cloud-guardrails plugin and cigua-guard use this one
// implementation. A plugin that refuses calls at SIGTERM fails every call
// the guard still routes to it while its endpoint is removed, and the route's
// failure mode decides (open for chat).
//
// Serve is how it stops once its context ends. It reports NOT_SERVING
// and keeps answering calls for Delay, while the endpoint is removed and
// callers that read health and endpoint updates move new calls elsewhere.
// Then it refuses new calls, ends the health Watch streams, and lets the
// calls in flight finish for up to Grace before it cuts them, so a long
// call cannot hold the shutdown until the process is killed.
type Drain struct {
	Delay, Grace time.Duration
}

// DrainFlags defines -drain-delay (default 5s) and -grace (default 10s) on fs
// and returns the Drain they set.
func DrainFlags(fs *flag.FlagSet) *Drain {
	d := &Drain{}
	fs.DurationVar(&d.Delay, "drain-delay", 5*time.Second, "how long calls are still answered after SIGTERM or SIGINT, with health already NOT_SERVING")
	fs.DurationVar(&d.Grace, "grace", 10*time.Second, "how long calls in flight may finish once new calls are refused")
	return d
}

// Run is Serve until SIGTERM or SIGINT, for a plugin's main: it logs the
// shutdown as name and, once the signal came, lets a second one end the
// process at once. It returns Serve's error, nil after a clean drain.
func (d Drain) Run(name string, s *grpc.Server, lis net.Listener, also ...*http.Server) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go func() {
		<-ctx.Done()
		log.Printf("%s shutting down: not serving; answering calls for %s, then draining for up to %s", name, d.Delay, d.Grace)
		stop() // a second signal ends the process at once
	}()
	return d.Serve(ctx, s, lis, also...)
}

// Serve registers the gRPC health service on s and serves s on lis until
// ctx ends, then stops s as d says. The HTTP servers in also are the
// caller's to start: they keep serving for the delay and are shut down with
// s, and closed if their requests outlive the grace. Serve returns s.Serve's
// error.
func (d Drain) Serve(ctx context.Context, s *grpc.Server, lis net.Listener, also ...*http.Server) error {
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
	grace, cancel := context.WithTimeout(context.Background(), d.Grace)
	defer cancel()
	var httpStopped sync.WaitGroup
	for _, h := range also {
		httpStopped.Go(func() {
			if h.Shutdown(grace) != nil {
				_ = h.Close()
			}
		})
	}
	// A Watch stream never ends on its own, and GracefulStop waits for
	// every stream: without this the shutdown would always take Grace.
	close(endWatches)
	drained := make(chan struct{})
	go func() {
		s.GracefulStop()
		close(drained)
	}()
	select {
	case <-drained:
	case <-grace.Done():
		s.Stop()
		<-drained
	}
	httpStopped.Wait()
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
