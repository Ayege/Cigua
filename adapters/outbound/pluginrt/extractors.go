package pluginrt

import (
	"context"
	"fmt"

	"google.golang.org/grpc"

	pluginv1 "github.com/thureon/thureon/contracts/gen/go/thureon/plugin/v1"
	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
)

// GRPCExtractors implements ports.ExtractorRunner over the Extractor gRPC
// contract (ADR-0014). Like detectors, extractors that are down at startup
// stay listed without media types and are described again in the background.
type GRPCExtractors struct {
	set *pluginSet[pluginv1.ExtractorClient, ports.ExtractorRef]
}

var _ ports.ExtractorRunner = (*GRPCExtractors)(nil)

// NewGRPCExtractors dials every extractor and calls Describe.
func NewGRPCExtractors(ctx context.Context, specs []PluginSpec) (*GRPCExtractors, error) {
	set, err := newPluginSet(ctx, "extractor", specs, func(c grpc.ClientConnInterface) pluginv1.ExtractorClient { return pluginv1.NewExtractorClient(c) },
		func(name string) ports.ExtractorRef { return ports.ExtractorRef{Name: name} }, describeExtractor)
	if err != nil {
		return nil, err
	}
	return &GRPCExtractors{set: set}, nil
}

func describeExtractor(ctx context.Context, name string, c pluginv1.ExtractorClient) (ports.ExtractorRef, bool) {
	desc, err := c.Describe(ctx, &pluginv1.DescribeRequest{})
	if err != nil || desc.GetKind() != pluginv1.PluginKind_PLUGIN_KIND_EXTRACTOR {
		return ports.ExtractorRef{}, false
	}
	return ports.ExtractorRef{Name: name, Version: desc.GetVersion(), MediaTypes: desc.GetMediaTypes()}, true
}

// Extractors implements ports.ExtractorRunner.
func (g *GRPCExtractors) Extractors() []ports.ExtractorRef { return g.set.list() }

// Extract implements ports.ExtractorRunner.
func (g *GRPCExtractors) Extract(ctx context.Context, name string, p domain.Part, lim domain.MultimodalLimits) (domain.Extraction, error) {
	cl, ok := g.set.client(name)
	if !ok {
		return domain.Extraction{}, fmt.Errorf("unknown extractor %q", name)
	}
	resp, err := cl.Extract(ctx, &pluginv1.ExtractRequest{MediaType: p.MediaType, Data: p.Data, Name: p.Name, Limits: LimitsToProto(lim)})
	if err != nil {
		return domain.Extraction{}, err
	}
	ex := domain.Extraction{Truncated: resp.GetTruncated()}
	for _, s := range resp.GetSegments() {
		ex.Segments = append(ex.Segments, domain.ExtractedSegment{Text: s.GetText(), Locator: s.GetLocator(), Hidden: s.GetHidden()})
	}
	return ex, nil
}

// LimitsToProto maps domain extraction limits to the wire message.
func LimitsToProto(l domain.MultimodalLimits) *pluginv1.ExtractLimits {
	return &pluginv1.ExtractLimits{MaxBytes: l.MaxBytes, MaxPages: int32(l.MaxPages), MaxFrames: int32(l.MaxFrames),
		MaxSeconds: int32(l.MaxSeconds), MaxTextBytes: l.MaxTextBytes}
}

// Close closes all connections.
func (g *GRPCExtractors) Close() { g.set.Close() }
