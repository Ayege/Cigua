package pluginrt

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"time"
	"unicode/utf8"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// GRPCDetectors implements ports.DetectorRunner over the Detector gRPC contract.
// Detectors that are not reachable at startup stay listed (so calls to them
// fail and the route's failure mode applies) and are described again in the
// background until they answer.
type GRPCDetectors struct {
	set    *pluginSet[pluginv1.DetectorClient, ports.DetectorRef]
	health health
	budget map[string]int // MaxInputBytes by plugin name
}

// Degraded lists detector plugins that are degraded (ADR-0019).
func (g *GRPCDetectors) Degraded() []string { return g.health.degraded() }

var _ ports.DetectorRunner = (*GRPCDetectors)(nil)

// Dial connects to a gRPC endpoint (plaintext for local/mesh, TLS if asked).
func Dial(endpoint string, useTLS bool) (*grpc.ClientConn, error) {
	creds := insecure.NewCredentials()
	if useTLS {
		creds = credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12})
	}
	return grpc.NewClient(endpoint, grpc.WithTransportCredentials(creds))
}

// DescribeName asks a Detector plugin for the name it reports in Describe.
// Tools that label output by plugin (cigua bench run) use it when the user
// gives no name. Routing keeps using the configured name.
func DescribeName(ctx context.Context, endpoint string, useTLS bool) (string, error) {
	conn, err := Dial(endpoint, useTLS)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	desc, err := pluginv1.NewDetectorClient(conn).Describe(ctx, &pluginv1.DescribeRequest{})
	if err != nil {
		return "", fmt.Errorf("describe %s: %w", endpoint, err)
	}
	return desc.GetName(), nil
}

// NewGRPCDetectors dials every detector and calls Describe to learn the
// detection ids and directions it implements.
func NewGRPCDetectors(ctx context.Context, specs []PluginSpec) (*GRPCDetectors, error) {
	bySpec := map[string]PluginSpec{}
	for _, sp := range specs {
		bySpec[sp.Name] = sp
	}
	// Shadow mode comes from the plugins file, not from the plugin itself.
	mode := func(r ports.DetectorRef) ports.DetectorRef {
		sp := bySpec[r.Name]
		r.Shadow, r.Replaces, r.ShadowPercent = sp.Shadow, sp.Replaces, sp.ShadowPercent
		return r
	}
	set, err := newPluginSet(ctx, "detector", specs, func(c grpc.ClientConnInterface) pluginv1.DetectorClient { return pluginv1.NewDetectorClient(c) },
		func(name string) ports.DetectorRef { return mode(ports.DetectorRef{Name: name}) },
		func(ctx context.Context, name string, c pluginv1.DetectorClient) (ports.DetectorRef, bool) {
			r, ok := describeDetector(ctx, name, c)
			return mode(r), ok
		})
	if err != nil {
		return nil, err
	}
	budget := map[string]int{}
	for _, sp := range specs {
		if sp.MaxInputBytes > 0 {
			budget[sp.Name] = sp.MaxInputBytes
		}
	}
	return &GRPCDetectors{set: set, budget: budget}, nil
}

// oversized reports content past a plugin's size budget (B181).
func (g *GRPCDetectors) oversized(name string, n int) bool {
	limit := g.budget[name]
	if limit <= 0 {
		limit = app.WindowBytes
	}
	return n > limit
}

func describeDetector(ctx context.Context, name string, c pluginv1.DetectorClient) (ports.DetectorRef, bool) {
	desc, err := c.Describe(ctx, &pluginv1.DescribeRequest{})
	if err != nil {
		return ports.DetectorRef{}, false
	}
	ref := ports.DetectorRef{Name: name, Version: desc.GetVersion()}
	for _, id := range desc.GetDetectionIds() {
		ref.Detections = append(ref.Detections, domain.DetectionID(id))
	}
	for _, d := range desc.GetDirections() {
		ref.Directions = append(ref.Directions, DirectionFromProto(d))
	}
	return ref, true
}

// Ready reports whether every detector has answered Describe.
func (g *GRPCDetectors) Ready() bool {
	for _, r := range g.set.list() {
		if len(r.Detections) == 0 {
			return false
		}
	}
	return true
}

// Detectors implements ports.DetectorRunner.
func (g *GRPCDetectors) Detectors() []ports.DetectorRef { return g.set.list() }

// Detect implements ports.DetectorRunner.
func (g *GRPCDetectors) Detect(ctx context.Context, name string, c domain.Content) (ports.DetectResult, error) {
	cl, ok := g.set.client(name)
	if !ok {
		return ports.DetectResult{}, fmt.Errorf("unknown detector %q", name)
	}
	if !g.health.allow(name) {
		return ports.DetectResult{}, fmt.Errorf("detector %s: %w", name, ErrDegraded)
	}
	resp, err := cl.Detect(ctx, &pluginv1.DetectRequest{
		RequestId:        c.RequestID,
		Direction:        DirectionToProto(c.Direction),
		Protocol:         ProtocolToProto(c.Protocol),
		Content:          c.Body,
		GroundingContext: c.Grounding,
		Attributes:       c.Attributes,
	})
	// A reply that raced the deadline (a plugin that gave up at its own
	// deadline and answered empty) is a timeout, not a clean result.
	if dl, ok := ctx.Deadline(); err == nil && ok && !time.Now().Before(dl) {
		err = status.Error(codes.DeadlineExceeded, "detector answered at or after its deadline")
	}
	var out ports.DetectResult
	if err == nil {
		out, err = g.validate(name, c.Body, resp)
	}
	// A call the caller cancelled (the client went away) says nothing about
	// plugin health. One that ran into the detector deadline does: a hung
	// plugin must degrade, or every request waits the full deadline for it.
	// Unless the content was past the plugin's size budget: then the input
	// caused the timeout (B181).
	if !errors.Is(ctx.Err(), context.Canceled) {
		g.health.record(name, causeOf(err, g.oversized(name, len(c.Body))))
	}
	if err != nil {
		return ports.DetectResult{}, err
	}
	return out, nil
}

// maxMessageBytes caps a detection message from a plugin (ADR-0046).
const maxMessageBytes = 512

// validate turns a plugin reply into a result. Plugin output is untrusted
// (ADR-0046): an id the plugin did not declare in Describe, or a span
// outside the content, fails the call, so the route's failure mode applies
// as for an error or a timeout. Scores are clamped to [0, 1] (NaN reads as
// 1) and messages are cut to 512 bytes. Spans are UTF-8 byte offsets into
// the content, [start, end).
func (g *GRPCDetectors) validate(name string, body []byte, resp *pluginv1.DetectResponse) (ports.DetectResult, error) {
	declared := map[domain.DetectionID]bool{}
	for _, r := range g.set.list() {
		if r.Name == name {
			for _, id := range r.Detections {
				declared[id] = true
			}
		}
	}
	out := ports.DetectResult{Redacted: resp.GetRedactedContent()}
	for _, d := range resp.GetDetections() {
		id := domain.DetectionID(d.GetDetectionId())
		if !declared[id] {
			return ports.DetectResult{}, fmt.Errorf("detector %s returned %q, which it did not declare in Describe", name, id)
		}
		score := d.GetScore()
		if math.IsNaN(score) || score > 1 {
			score = 1
		} else if score < 0 {
			score = 0
		}
		det := domain.Detection{ID: id, Score: score, Message: truncateUTF8(d.GetMessage(), maxMessageBytes), Detector: name}
		for _, s := range d.GetSpans() {
			start, end := int(s.GetStart()), int(s.GetEnd())
			if start < 0 || start > end || end > len(body) {
				return ports.DetectResult{}, fmt.Errorf("detector %s returned span [%d, %d) for %s outside the %d-byte content", name, start, end, id, len(body))
			}
			det.Spans = append(det.Spans, domain.Span{Start: start, End: end})
		}
		out.Detections = append(out.Detections, det)
	}
	return out, nil
}

// truncateUTF8 cuts s to at most n bytes without splitting a character.
func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// Close closes all connections.
func (g *GRPCDetectors) Close() { g.set.Close() }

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
