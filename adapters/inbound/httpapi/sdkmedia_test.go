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
// part in it: with nothing to inspect it the call is blocked, and with an
// extractor a clean one passes.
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
		for extractor, want := range map[bool]string{false: "block", true: "allow"} {
			var seen map[string]string
			eng := newScanEngine(&seen)
			read := false
			if extractor {
				eng.Extract = &app.ExtractParts{Extractors: &fakes.Extractors{
					Refs: []ports.ExtractorRef{{Name: "x", MediaTypes: []string{"image/*", "application/pdf"}}},
					Funcs: map[string]fakes.ExtractorFunc{"x": func(context.Context, domain.Part, domain.MultimodalLimits) (domain.Extraction, error) {
						read = true
						return domain.Extraction{}, nil
					}},
				}}
			}
			resp, err := http.Post(serve(t, eng).URL+"/v1/scan/message", "application/json", bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			var out map[string]any
			_ = json.NewDecoder(resp.Body).Decode(&out)
			_ = resp.Body.Close()
			if out["action"] != want || read != extractor {
				t.Errorf("%s, extractor %v: action %v (extractor read the part: %v), want %s", name, extractor, out["action"], read, want)
			}
		}
	}
}
