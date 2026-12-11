package pluginrt

import (
	"context"

	"google.golang.org/grpc"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// GRPCTarget implements ports.TargetAdapter over the TargetAdapter gRPC
// contract. Close it when the run is done.
type GRPCTarget struct {
	name   string
	conn   *grpc.ClientConn
	client pluginv1.TargetAdapterClient
}

var _ ports.TargetAdapter = (*GRPCTarget)(nil)

// NewGRPCTarget connects to a TargetAdapter plugin.
func NewGRPCTarget(spec PluginSpec) (*GRPCTarget, error) {
	conn, err := Dial(spec)
	if err != nil {
		return nil, err
	}
	return &GRPCTarget{name: spec.Name, conn: conn, client: pluginv1.NewTargetAdapterClient(conn)}, nil
}

// Close closes the connection to the plugin (B465).
func (t *GRPCTarget) Close() error { return t.conn.Close() }

// Name implements ports.TargetAdapter.
func (t *GRPCTarget) Name() string { return t.name }

// Send implements ports.TargetAdapter.
func (t *GRPCTarget) Send(ctx context.Context, conv []domain.Turn) (string, error) {
	req := &pluginv1.SendRequest{}
	for _, c := range conv {
		req.Turns = append(req.Turns, &pluginv1.Turn{Role: c.Role, Content: c.Content})
	}
	resp, err := t.client.Send(ctx, req)
	if err != nil {
		return "", err
	}
	return resp.GetContent(), nil
}
