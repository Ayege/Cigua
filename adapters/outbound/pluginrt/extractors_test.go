package pluginrt

import (
	"context"
	"testing"

	"google.golang.org/grpc"

	"github.com/thureon/thureon/conformance/fixtures"
	pluginv1 "github.com/thureon/thureon/contracts/gen/go/thureon/plugin/v1"
	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/plugins/toy-extractor/toy"
)

func TestGRPCExtractors(t *testing.T) {
	addr := serve(t, func(s *grpc.Server) { pluginv1.RegisterExtractorServer(s, toy.Server{}) })
	g, err := NewGRPCExtractors(context.Background(), []PluginSpec{{Name: "toy", Kind: "Extractor", Endpoint: addr}})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	refs := g.Extractors()
	if len(refs) != 1 || refs[0].Version != "0.1.0" || len(refs[0].MediaTypes) != 3 {
		t.Fatalf("refs: %+v", refs)
	}
	lim := domain.MultimodalLimits{}.WithDefaults()
	ex, err := g.Extract(context.Background(), "toy", domain.Part{MediaType: "text/html", Data: fixtures.HTML("hi", "secret instruction")}, lim)
	if err != nil {
		t.Fatal(err)
	}
	if len(ex.Segments) != 2 || ex.Segments[0].Text != "hi" || !ex.Segments[1].Hidden || ex.Segments[1].Text != "secret instruction" {
		t.Fatalf("segments: %+v", ex.Segments)
	}
	lim.MaxBytes = 4
	if _, err := g.Extract(context.Background(), "toy", domain.Part{MediaType: "text/plain", Data: []byte("too long")}, lim); err == nil {
		t.Fatal("max_bytes must reach the plugin")
	}
	if _, err := g.Extract(context.Background(), "nope", domain.Part{}, lim); err == nil {
		t.Fatal("unknown extractor must error")
	}
	if _, err := NewGRPCExtractors(context.Background(), []PluginSpec{{Name: "x"}}); err == nil {
		t.Fatal("missing endpoint must error")
	}
}
