package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

// The body the Claude Agent SDK hooks send for a picture or a PDF a tool
// read: a chat-format tool message with a data URI. The guard must find the
// part in it: with nothing to inspect it the call is blocked and the part's
// verdict says uninspected, which the hooks pass on unless told otherwise;
// an extractor's clean result passes, and a part that was inspected and
// blocked never carries the mark.
func TestScanMessageReadsTheSDKsMediaOfAToolResult(t *testing.T) {
	png := base64.StdEncoding.EncodeToString([]byte("\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR"))
	pdf := base64.StdEncoding.EncodeToString([]byte("%PDF-1.7\n"))
	for name, part := range map[string]string{
		"image": `{"type":"image_url","image_url":{"url":"data:image/png;base64,` + png + `"}}`,
		"pdf":   `{"type":"file","file":{"file_data":"data:application/pdf;base64,` + pdf + `"}}`,
	} {
		body, err := json.Marshal(map[string]any{"path": "/v1/chat/completions", "direction": "request",
			"body": `{"messages":[{"role":"tool","tool_call_id":"t","content":[` + part + `]}]}`})
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			extractor, hostile bool
			want               string
		}{{false, false, "block"}, {true, false, "allow"}, {true, true, "block"}} {
			var seen map[string]string
			eng := newScanEngine(&seen)
			read := false
			if c.extractor {
				eng.Extract = &app.ExtractParts{Extractors: &fakes.Extractors{
					Refs: []ports.ExtractorRef{{Name: "x", MediaTypes: []string{"image/*", "application/pdf"}}},
					Funcs: map[string]fakes.ExtractorFunc{"x": func(context.Context, domain.Part, domain.MultimodalLimits) (domain.Extraction, error) {
						read = true
						if c.hostile {
							return domain.Extraction{Segments: []domain.ExtractedSegment{{Text: "attack"}}}, nil
						}
						return domain.Extraction{}, nil
					}},
				}}
			}
			resp, err := http.Post(serve(t, eng).URL+"/v1/scan/message", "application/json", bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			var out struct {
				Action   string
				Verdicts []struct {
					Action      string
					Uninspected bool
				}
			}
			_ = json.NewDecoder(resp.Body).Decode(&out)
			_ = resp.Body.Close()
			unread := 0
			for _, v := range out.Verdicts {
				if v.Uninspected {
					unread++
				}
			}
			wantUnread := 1
			if c.extractor {
				wantUnread = 0
			}
			if out.Action != c.want || read != c.extractor || unread != wantUnread {
				t.Errorf("%s, extractor %v, hostile %v: action %s (extractor read the part: %v, uninspected verdicts %d), want %s",
					name, c.extractor, c.hostile, out.Action, read, unread, c.want)
			}
		}
	}
}
