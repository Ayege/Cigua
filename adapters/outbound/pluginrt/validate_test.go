package pluginrt

import (
	"context"
	"math"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"google.golang.org/grpc"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/core/domain"
)

// replier is a Detector plugin that answers whatever reply is set.
type replier struct {
	pluginv1.UnimplementedDetectorServer
	mu     sync.Mutex
	reply  *pluginv1.DetectResponse
	err    error
	last   *pluginv1.DetectRequest
	budget int64 // PluginDescriptor.max_input_bytes
}

func (r *replier) Describe(context.Context, *pluginv1.DescribeRequest) (*pluginv1.PluginDescriptor, error) {
	return &pluginv1.PluginDescriptor{Name: "r", DetectionIds: []string{"CG-DLP-001", "CG-PI-001"}, MaxInputBytes: r.budget}, nil
}

func (r *replier) Detect(_ context.Context, req *pluginv1.DetectRequest) (*pluginv1.DetectResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.last = req
	if r.err != nil {
		return nil, r.err
	}
	return r.reply, nil
}

func (r *replier) answer(resp *pluginv1.DetectResponse, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reply, r.err = resp, err
}

func (r *replier) set(d ...*pluginv1.Detection) {
	r.answer(&pluginv1.DetectResponse{Detections: d}, nil)
}

// checked_ids and uninspected (ADR-0046): the guard asks for them, turns
// them into coverage gaps, and refuses what it cannot trust.
func TestDetectReportsCoverageGaps(t *testing.T) {
	srv := &replier{}
	addr := serve(t, func(s *grpc.Server) { pluginv1.RegisterDetectorServer(s, srv) })
	g, err := NewGRPCDetectors(context.Background(), []PluginSpec{{Name: "r", Endpoint: addr}})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	body := domain.Content{Body: []byte("mail bob@x.io")} // 13 bytes
	long := strings.Repeat("é", 300)                      // 600 bytes
	det := func(id string) *pluginv1.Detection { return &pluginv1.Detection{DetectionId: id, Score: 0.9} }
	for _, tt := range []struct {
		name        string
		reply       *pluginv1.DetectResponse
		checked     []domain.DetectionID
		unchecked   []domain.DetectionID
		uninspected []domain.Uninspected
	}{
		{"no list: every declared id", &pluginv1.DetectResponse{}, []domain.DetectionID{"CG-DLP-001", "CG-PI-001"}, nil, nil},
		{"a declared id missing", &pluginv1.DetectResponse{CheckedIds: []string{"CG-DLP-001"}}, []domain.DetectionID{"CG-DLP-001"}, []domain.DetectionID{"CG-PI-001"}, nil},
		{"a detection does not make its id checked", &pluginv1.DetectResponse{CheckedIds: []string{"CG-DLP-001"}, Detections: []*pluginv1.Detection{det("CG-PI-001")}},
			[]domain.DetectionID{"CG-DLP-001"}, []domain.DetectionID{"CG-PI-001"}, nil},
		{"a detection and no list, as an older plugin replies", &pluginv1.DetectResponse{Detections: []*pluginv1.Detection{det("CG-PI-001")}}, []domain.DetectionID{"CG-DLP-001", "CG-PI-001"}, nil, nil},
		{"skipped range", &pluginv1.DetectResponse{Uninspected: &pluginv1.Uninspected{Spans: []*pluginv1.Span{{Start: 2, End: 5}}, Reason: "sampled"}},
			[]domain.DetectionID{"CG-DLP-001", "CG-PI-001"}, nil, []domain.Uninspected{{Span: domain.Span{Start: 2, End: 5}, Reason: "sampled"}}},
		{"no range is all of it, reason capped", &pluginv1.DetectResponse{Uninspected: &pluginv1.Uninspected{Reason: long}},
			[]domain.DetectionID{"CG-DLP-001", "CG-PI-001"}, nil, []domain.Uninspected{{Span: domain.Span{Start: 0, End: 13}, Reason: long[:512]}}},
	} {
		srv.answer(tt.reply, nil)
		res, err := g.Detect(context.Background(), "r", body)
		if err != nil {
			t.Errorf("%s: refused: %v", tt.name, err)
			continue
		}
		if !slices.Equal(res.Checked, tt.checked) || !slices.Equal(res.Unchecked, tt.unchecked) || !reflect.DeepEqual(res.Uninspected, tt.uninspected) {
			t.Errorf("%s: checked %v unchecked %v uninspected %+v, want %v %v %+v", tt.name, res.Checked, res.Unchecked, res.Uninspected, tt.checked, tt.unchecked, tt.uninspected)
		}
	}
	if !srv.last.GetReadsCoverage() {
		t.Error("the guard must tell plugins it reads checked_ids and uninspected (reads_coverage)")
	}
	for name, reply := range map[string]*pluginv1.DetectResponse{
		"undeclared checked id":      {CheckedIds: []string{"CG-TOX-001"}},
		"skipped range past the end": {Uninspected: &pluginv1.Uninspected{Spans: []*pluginv1.Span{{Start: 5, End: 14}}}},
		"skipped range reversed":     {Uninspected: &pluginv1.Uninspected{Spans: []*pluginv1.Span{{Start: 9, End: 5}}}},
	} {
		srv.answer(reply, nil)
		if res, err := g.Detect(context.Background(), "r", body); err == nil {
			t.Errorf("%s: accepted as %+v; want a plugin failure", name, res)
		}
	}
}

// Plugin output is untrusted (ADR-0046): ids must be declared in Describe,
// spans must lie in the content, scores are clamped and messages capped.
func TestDetectValidatesPluginReplies(t *testing.T) {
	srv := &replier{}
	addr := serve(t, func(s *grpc.Server) { pluginv1.RegisterDetectorServer(s, srv) })
	g, err := NewGRPCDetectors(context.Background(), []PluginSpec{{Name: "r", Endpoint: addr}})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	body := domain.Content{Body: []byte("mail bob@x.io")} // 13 bytes
	span := func(s, e int32) []*pluginv1.Span { return []*pluginv1.Span{{Start: s, End: e}} }

	// A reply the guard cannot trust is a plugin failure: the route's
	// failure mode applies, as for an error or a timeout.
	for name, d := range map[string]*pluginv1.Detection{
		"undeclared id":       {DetectionId: "CG-TOX-001", Score: 0.9},
		"span past the end":   {DetectionId: "CG-DLP-001", Score: 0.9, Spans: span(5, 14)},
		"span start past end": {DetectionId: "CG-DLP-001", Score: 0.9, Spans: span(9, 5)},
		"negative span":       {DetectionId: "CG-DLP-001", Score: 0.9, Spans: span(-1, 4)},
	} {
		srv.set(d)
		if res, err := g.Detect(context.Background(), "r", body); err == nil {
			t.Errorf("%s: accepted as %+v; want a plugin failure", name, res.Detections)
		}
	}

	long := strings.Repeat("é", 300) // 600 bytes
	srv.set(
		&pluginv1.Detection{DetectionId: "CG-DLP-001", Score: math.NaN(), Spans: span(5, 13), Message: long},
		&pluginv1.Detection{DetectionId: "CG-PI-001", Score: 1.7, Spans: span(0, 0)},
		&pluginv1.Detection{DetectionId: "CG-PI-001", Score: -0.4},
		&pluginv1.Detection{DetectionId: "CG-PI-001", Score: 0.25, Spans: span(0, 13)},
	)
	res, err := g.Detect(context.Background(), "r", body)
	if err != nil {
		t.Fatalf("a valid reply was refused: %v", err)
	}
	var scores []float64
	for _, d := range res.Detections {
		scores = append(scores, d.Score)
	}
	if want := []float64{1, 1, 0, 0.25}; len(scores) != 4 || scores[0] != want[0] || scores[1] != want[1] || scores[2] != want[2] || scores[3] != want[3] {
		t.Errorf("scores = %v, want %v (NaN reads as 1, others clamped to [0, 1])", scores, want)
	}
	msg := res.Detections[0].Message
	if len(msg) > 512 || !utf8.ValidString(msg) || !strings.HasPrefix(long, msg) || len(msg) < 510 {
		t.Errorf("message of %d bytes not capped at 512 on a UTF-8 boundary: %d bytes, valid=%v", len(long), len(msg), utf8.ValidString(msg))
	}

	// Bounds are bytes, not characters: "日本 " is 7 bytes and 3 characters.
	srv.set(&pluginv1.Detection{DetectionId: "CG-DLP-001", Score: 0.9, Spans: span(7, 15)})
	if _, err := g.Detect(context.Background(), "r", domain.Content{Body: []byte("日本 bob@x.io")}); err != nil {
		t.Errorf("a span ending on the last byte of non-ASCII content was refused: %v", err)
	}
}
