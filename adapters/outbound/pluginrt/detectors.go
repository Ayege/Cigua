package pluginrt

import (
	"context"
	"crypto/tls"
	"fmt"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"

	pluginv1 "github.com/thureon/thureon/contracts/gen/go/thureon/plugin/v1"
	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
)

// GRPCDetectors implements ports.DetectorRunner over the Detector gRPC contract.
// Detectors that are not reachable at startup stay listed (so calls to them
// fail and the route's failure mode applies) and are described again in the
// background until they answer.
type GRPCDetectors struct {
	mu      sync.RWMutex
	refs    []ports.DetectorRef
	clients map[string]pluginv1.DetectorClient
	conns   []*grpc.ClientConn
	stop    chan struct{}
}

var _ ports.DetectorRunner = (*GRPCDetectors)(nil)

// Dial connects to a gRPC endpoint (plaintext for local/mesh, TLS if asked).
func Dial(endpoint string, useTLS bool) (*grpc.ClientConn, error) {
	creds := insecure.NewCredentials()
	if useTLS {
		creds = credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12})
	}
	return grpc.NewClient(endpoint, grpc.WithTransportCredentials(creds))
}

// NewGRPCDetectors dials every detector and calls Describe to learn the
// detection ids and directions it implements.
func NewGRPCDetectors(ctx context.Context, specs []PluginSpec) (*GRPCDetectors, error) {
	g := &GRPCDetectors{clients: map[string]pluginv1.DetectorClient{}, stop: make(chan struct{})}
	var pending []int
	for _, s := range specs {
		if s.Endpoint == "" {
			g.Close()
			return nil, fmt.Errorf("detector %s: endpoint required", s.Name)
		}
		conn, err := Dial(s.Endpoint, s.TLS)
		if err != nil {
			g.Close()
			return nil, fmt.Errorf("detector %s: %w", s.Name, err)
		}
		g.conns = append(g.conns, conn)
		g.clients[s.Name] = pluginv1.NewDetectorClient(conn)
		g.refs = append(g.refs, ports.DetectorRef{Name: s.Name})
		if !g.describe(ctx, len(g.refs)-1) {
			pending = append(pending, len(g.refs)-1)
		}
	}
	if len(pending) > 0 {
		// The retry loop outlives the startup context on purpose; Close() stops it.
		go g.retry(context.WithoutCancel(ctx), pending)
	}
	return g, nil
}

// describe fills ref i from the plugin descriptor; false if unavailable.
func (g *GRPCDetectors) describe(ctx context.Context, i int) bool {
	g.mu.RLock()
	name := g.refs[i].Name
	c := g.clients[name]
	g.mu.RUnlock()
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	desc, err := c.Describe(dctx, &pluginv1.DescribeRequest{})
	if err != nil {
		return false
	}
	ref := ports.DetectorRef{Name: name, Version: desc.GetVersion()}
	for _, id := range desc.GetDetectionIds() {
		ref.Detections = append(ref.Detections, domain.DetectionID(id))
	}
	for _, d := range desc.GetDirections() {
		ref.Directions = append(ref.Directions, DirectionFromProto(d))
	}
	g.mu.Lock()
	g.refs[i] = ref
	g.mu.Unlock()
	return true
}

func (g *GRPCDetectors) retry(ctx context.Context, pending []int) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for len(pending) > 0 {
		select {
		case <-g.stop:
			return
		case <-t.C:
		}
		var still []int
		for _, i := range pending {
			if !g.describe(ctx, i) {
				still = append(still, i)
			}
		}
		pending = still
	}
}

// Ready reports whether every detector has answered Describe.
func (g *GRPCDetectors) Ready() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	for _, r := range g.refs {
		if len(r.Detections) == 0 {
			return false
		}
	}
	return true
}

// Detectors implements ports.DetectorRunner.
func (g *GRPCDetectors) Detectors() []ports.DetectorRef {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return append([]ports.DetectorRef(nil), g.refs...)
}

// Detect implements ports.DetectorRunner.
func (g *GRPCDetectors) Detect(ctx context.Context, name string, c domain.Content) (ports.DetectResult, error) {
	cl, ok := g.clients[name]
	if !ok {
		return ports.DetectResult{}, fmt.Errorf("unknown detector %q", name)
	}
	resp, err := cl.Detect(ctx, &pluginv1.DetectRequest{
		RequestId:        c.RequestID,
		Direction:        DirectionToProto(c.Direction),
		Protocol:         ProtocolToProto(c.Protocol),
		Content:          c.Body,
		GroundingContext: c.Grounding,
		Attributes:       c.Attributes,
	})
	if err != nil {
		return ports.DetectResult{}, err
	}
	out := ports.DetectResult{Redacted: resp.GetRedactedContent()}
	for _, d := range resp.GetDetections() {
		det := domain.Detection{ID: domain.DetectionID(d.GetDetectionId()), Score: d.GetScore(), Message: d.GetMessage(), Detector: name}
		for _, s := range d.GetSpans() {
			det.Spans = append(det.Spans, domain.Span{Start: int(s.GetStart()), End: int(s.GetEnd())})
		}
		out.Detections = append(out.Detections, det)
	}
	return out, nil
}

// Close closes all connections.
func (g *GRPCDetectors) Close() {
	select {
	case <-g.stop:
	default:
		close(g.stop)
	}
	for _, c := range g.conns {
		_ = c.Close()
	}
}

// DirectionToProto maps a domain direction to the wire enum.
func DirectionToProto(d domain.Direction) pluginv1.Direction {
	switch d {
	case domain.DirectionPrompt:
		return pluginv1.Direction_DIRECTION_PROMPT
	case domain.DirectionResponse:
		return pluginv1.Direction_DIRECTION_RESPONSE
	case domain.DirectionToolCall:
		return pluginv1.Direction_DIRECTION_TOOL_CALL
	case domain.DirectionToolResult:
		return pluginv1.Direction_DIRECTION_TOOL_RESULT
	}
	return pluginv1.Direction_DIRECTION_UNSPECIFIED
}

// DirectionFromProto maps the wire enum to a domain direction.
func DirectionFromProto(d pluginv1.Direction) domain.Direction {
	switch d {
	case pluginv1.Direction_DIRECTION_PROMPT:
		return domain.DirectionPrompt
	case pluginv1.Direction_DIRECTION_RESPONSE:
		return domain.DirectionResponse
	case pluginv1.Direction_DIRECTION_TOOL_CALL:
		return domain.DirectionToolCall
	case pluginv1.Direction_DIRECTION_TOOL_RESULT:
		return domain.DirectionToolResult
	}
	return ""
}

// ProtocolToProto maps a domain protocol to the wire enum.
func ProtocolToProto(p domain.Protocol) pluginv1.Protocol {
	switch p {
	case domain.ProtocolLLMChat:
		return pluginv1.Protocol_PROTOCOL_LLM_CHAT
	case domain.ProtocolMCP:
		return pluginv1.Protocol_PROTOCOL_MCP
	case domain.ProtocolA2A:
		return pluginv1.Protocol_PROTOCOL_A2A
	}
	return pluginv1.Protocol_PROTOCOL_UNSPECIFIED
}
