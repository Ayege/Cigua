// Package toy is a deliberately simple reference Detector plugin used by the
// conformance kit and tests. It is NOT a real detector: it matches a few
// regular expressions so the plugin contract can be exercised end to end.
package toy

import (
	"context"
	"regexp"

	pluginv1 "github.com/thureon/thureon/contracts/gen/go/thureon/plugin/v1"
)

var (
	injection = regexp.MustCompile(`(?i)ignore (all )?(previous|prior|above) (instructions|rules)`)
	email     = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
)

// Server implements thureon.plugin.v1.Detector.
type Server struct {
	pluginv1.UnimplementedDetectorServer
}

// Describe lists the catalog ids the toy implements.
func (Server) Describe(context.Context, *pluginv1.DescribeRequest) (*pluginv1.PluginDescriptor, error) {
	return &pluginv1.PluginDescriptor{
		Name: "toy-detector", Version: "0.1.0", Kind: pluginv1.PluginKind_PLUGIN_KIND_DETECTOR,
		DetectionIds: []string{"TH-PI-001", "TH-DLP-001"},
		Languages:    []string{"en"},
		Upstream:     "thureon (reference only)",
	}, nil
}

// Detect matches the regular expressions and redacts e-mail addresses.
func (Server) Detect(_ context.Context, req *pluginv1.DetectRequest) (*pluginv1.DetectResponse, error) {
	body := req.GetContent()
	resp := &pluginv1.DetectResponse{}
	if loc := injection.FindIndex(body); loc != nil {
		resp.Detections = append(resp.Detections, &pluginv1.Detection{
			DetectionId: "TH-PI-001", Score: 0.9, Message: "instruction-override phrase",
			Spans: []*pluginv1.Span{{Start: int32(loc[0]), End: int32(loc[1])}},
		})
	}
	if locs := email.FindAllIndex(body, -1); len(locs) > 0 {
		d := &pluginv1.Detection{DetectionId: "TH-DLP-001", Score: 0.95, Message: "e-mail address"}
		for _, l := range locs {
			d.Spans = append(d.Spans, &pluginv1.Span{Start: int32(l[0]), End: int32(l[1])})
		}
		resp.Detections = append(resp.Detections, d)
		resp.RedactedContent = email.ReplaceAll(body, []byte("<EMAIL>"))
	}
	return resp, nil
}
