package pluginrt

import (
	"context"

	pluginv1 "github.com/thureon/thureon/contracts/gen/go/thureon/plugin/v1"
	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
)

// GRPCTarget implements ports.TargetAdapter over the TargetAdapter gRPC contract.
type GRPCTarget struct {
	name   string
	client pluginv1.TargetAdapterClient
}

var _ ports.TargetAdapter = (*GRPCTarget)(nil)

// NewGRPCTarget connects to a TargetAdapter plugin.
func NewGRPCTarget(spec PluginSpec) (*GRPCTarget, error) {
	conn, err := Dial(spec.Endpoint, spec.TLS)
	if err != nil {
		return nil, err
	}
	return &GRPCTarget{name: spec.Name, client: pluginv1.NewTargetAdapterClient(conn)}, nil
}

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
