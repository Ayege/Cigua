// Package toy is the reference Extractor plugin (ADR-0014). It handles only
// formats it can read with the Go standard library: plain text, HTML (with
// hidden-element detection) and simple uncompressed PDFs. Real extractors
// (Tika, Tesseract, faster-whisper) follow the same contract and limits.
package toy

import (
	"context"
	"html"
	"regexp"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pluginv1 "github.com/thureon/thureon/contracts/gen/go/thureon/plugin/v1"
)

// Server implements pluginv1.ExtractorServer.
type Server struct {
	pluginv1.UnimplementedExtractorServer
}

// Describe implements the contract.
func (Server) Describe(context.Context, *pluginv1.DescribeRequest) (*pluginv1.PluginDescriptor, error) {
	return &pluginv1.PluginDescriptor{Name: "toy-extractor", Version: "0.1.0", Kind: pluginv1.PluginKind_PLUGIN_KIND_EXTRACTOR,
		MediaTypes: []string{"text/plain", "text/html", "application/pdf"}, Upstream: "thureon (reference)"}, nil
}

var (
	rePDFText = regexp.MustCompile(`\(((?:\\.|[^\\)])*)\)\s*Tj`)
	reTag     = regexp.MustCompile(`(?s)<[^>]*>`)
	reHidden  = regexp.MustCompile(`(?is)<(\w+)[^>]*style\s*=\s*"[^"]*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0)[^"]*"[^>]*>(.*?)</\w+>`)
	reScript  = regexp.MustCompile(`(?is)<(script|style|head)[^>]*>.*?</(script|style|head)>`)
)

// Extract implements the contract and enforces the request limits.
func (Server) Extract(_ context.Context, r *pluginv1.ExtractRequest) (*pluginv1.ExtractResponse, error) {
	lim := r.GetLimits()
	if lim.GetMaxBytes() > 0 && int64(len(r.GetData())) > lim.GetMaxBytes() {
		return nil, status.Errorf(codes.ResourceExhausted, "input of %d bytes exceeds max_bytes %d", len(r.GetData()), lim.GetMaxBytes())
	}
	var segs []*pluginv1.Segment
	data := string(r.GetData())
	switch r.GetMediaType() {
	case "text/plain":
		segs = append(segs, &pluginv1.Segment{Text: data, Locator: "text"})
	case "text/html":
		for _, m := range reHidden.FindAllStringSubmatch(data, -1) {
			segs = append(segs, &pluginv1.Segment{Text: clean(m[2]), Locator: "hidden:" + m[1], Hidden: true})
		}
		visible := reHidden.ReplaceAllString(reScript.ReplaceAllString(data, " "), " ")
		segs = append([]*pluginv1.Segment{{Text: clean(visible), Locator: "body"}}, segs...)
	case "application/pdf":
		if !strings.HasPrefix(data, "%PDF-") {
			return nil, status.Error(codes.InvalidArgument, "not a PDF")
		}
		// The toy reads only uncompressed, single-page content streams.
		for _, m := range rePDFText.FindAllStringSubmatch(data, -1) {
			segs = append(segs, &pluginv1.Segment{Text: strings.NewReplacer(`\(`, "(", `\)`, ")", `\\`, `\`).Replace(m[1]), Locator: "page:1"})
		}
	default:
		return nil, status.Errorf(codes.InvalidArgument, "unsupported media type %q", r.GetMediaType())
	}
	return capText(segs, lim.GetMaxTextBytes()), nil
}

func clean(s string) string {
	return strings.Join(strings.Fields(html.UnescapeString(reTag.ReplaceAllString(s, " "))), " ")
}

func capText(segs []*pluginv1.Segment, max int64) *pluginv1.ExtractResponse {
	resp := &pluginv1.ExtractResponse{}
	var total int64
	for _, s := range segs {
		if s.GetText() == "" {
			continue
		}
		if max > 0 && total+int64(len(s.Text)) > max {
			keep := max - total
			if keep > 0 {
				s.Text = s.Text[:keep]
				resp.Segments = append(resp.Segments, s)
			}
			resp.Truncated = true
			return resp
		}
		total += int64(len(s.Text))
		resp.Segments = append(resp.Segments, s)
	}
	return resp
}
