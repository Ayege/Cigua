package guardrails

import (
	"context"
	"net"

	"google.golang.org/grpc"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/sdk/go/pluginserve"
)

// Serve serves srv and the gRPC health service on lis until ctx ends, then
// stops as d says (B99). opts are the server's options, such as TLS
// (pluginserve.Options).
func Serve(ctx context.Context, lis net.Listener, srv *Server, d pluginserve.Drain, opts ...grpc.ServerOption) error {
	s := grpc.NewServer(opts...)
	pluginv1.RegisterDetectorServer(s, srv)
	return d.Serve(ctx, s, lis)
}
