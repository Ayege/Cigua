package verify

import (
	"context"
	"testing"

	"google.golang.org/grpc"

	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/plugins/toy-extractor/toy"
)

func serveExtractor(t *testing.T, srv pluginv1.ExtractorServer) pluginv1.ExtractorClient {
	t.Helper()
	conn, err := pluginrt.Dial(pluginrt.PluginSpec{Endpoint: serveWith(t, func(s *grpc.Server) { pluginv1.RegisterExtractorServer(s, srv) })})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return pluginv1.NewExtractorClient(conn)
}

// TestToyExtractorPasses: the reference Extractor passes conformance (15.3).
func TestToyExtractorPasses(t *testing.T) {
	r, err := Extractor(context.Background(), serveExtractor(t, toy.Server{}), ExtractorOptions{Iterations: 3})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range r.Checks {
		if !c.Pass && !c.Warn {
			t.Errorf("FAIL %s: %s", c.Name, c.Detail)
		}
	}
	if !r.Passed() || r.Plugin != "toy-extractor" {
		t.Fatal("toy extractor must pass conformance")
	}
}

// greedy ignores every limit.
type greedy struct{ toy.Server }

func (greedy) Extract(_ context.Context, r *pluginv1.ExtractRequest) (*pluginv1.ExtractResponse, error) {
	return &pluginv1.ExtractResponse{Segments: []*pluginv1.Segment{{Text: "CIGUA CONFORMANCE MARKER and much more text"}}}, nil
}

func TestLimitIgnoringExtractorFails(t *testing.T) {
	r, err := Extractor(context.Background(), serveExtractor(t, greedy{}), ExtractorOptions{Iterations: 1})
	if err != nil {
		t.Fatal(err)
	}
	failed := map[string]bool{}
	for _, c := range r.Checks {
		if !c.Pass && !c.Warn {
			failed[c.Name] = true
		}
	}
	if r.Passed() || !failed["fixture.pdf.max_text_bytes"] || !failed["fixture.pdf.max_bytes"] {
		t.Fatalf("limit violations must fail: %v", failed)
	}
}
