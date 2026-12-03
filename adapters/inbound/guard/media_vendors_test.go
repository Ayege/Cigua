package guard

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

// Bedrock Converse and Gemini media blocks become parts for the extractors,
// with the type the block declares; their base64 is never a text segment.
func TestVendorMediaBlocksBecomeParts(t *testing.T) {
	small := "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="
	large := base64.StdEncoding.EncodeToString([]byte("\x89PNG\r\n\x1a\n" + strings.Repeat("\x00\x01\x02\xff", 4096)))
	note := base64.StdEncoding.EncodeToString([]byte("meeting notes for monday"))
	for _, payload := range []string{small, large} {
		for _, c := range []struct {
			name, body, wantType string
			f                    Format
			wantDir              domain.Direction
		}{
			{"bedrock image", `{"messages":[{"role":"user","content":[{"image":{"format":"png","source":{"bytes":"` + payload + `"}}}]}]}`, "image/png", FormatBedrockConverse, domain.DirectionPrompt},
			{"bedrock jpeg image", `{"messages":[{"role":"user","content":[{"image":{"format":"jpeg","source":{"bytes":"` + payload + `"}}}]}]}`, "image/jpeg", FormatBedrockConverse, domain.DirectionPrompt},
			{"bedrock document", `{"messages":[{"role":"user","content":[{"document":{"format":"pdf","name":"report","source":{"bytes":"` + payload + `"}}}]}]}`, "application/pdf", FormatBedrockConverse, domain.DirectionPrompt},
			{"bedrock docx document", `{"messages":[{"role":"user","content":[{"document":{"format":"docx","name":"report","source":{"bytes":"` + payload + `"}}}]}]}`,
				"application/vnd.openxmlformats-officedocument.wordprocessingml.document", FormatBedrockConverse, domain.DirectionPrompt},
			{"bedrock video", `{"messages":[{"role":"user","content":[{"video":{"format":"mp4","source":{"bytes":"` + payload + `"}}}]}]}`, "video/mp4", FormatBedrockConverse, domain.DirectionPrompt},
			{"bedrock image in a tool result", `{"messages":[{"role":"user","content":[{"toolResult":{"toolUseId":"t","content":[{"image":{"format":"png","source":{"bytes":"` + payload + `"}}}]}}]}]}`,
				"image/png", FormatBedrockConverse, domain.DirectionToolResult},
			{"gemini inlineData", `{"contents":[{"role":"user","parts":[{"inlineData":{"mimeType":"image/png","data":"` + payload + `"}}]}]}`, "image/png", FormatGemini, domain.DirectionPrompt},
			{"gemini inline_data", `{"contents":[{"role":"user","parts":[{"inline_data":{"mime_type":"image/png","data":"` + payload + `"}}]}]}`, "image/png", FormatGemini, domain.DirectionPrompt},
		} {
			p, err := parseRequest(c.f, []byte(c.body))
			if err != nil {
				t.Fatal(err)
			}
			if len(p.parts) != 1 || p.parts[0].MediaType != c.wantType || p.parts[0].Direction != c.wantDir || len(p.parts[0].Data) == 0 {
				t.Errorf("%s (%d bytes): parts %+v, want one %s part with data in %s", c.name, len(payload), partsOf(p), c.wantType, c.wantDir)
			}
			for _, s := range p.segments {
				if strings.Contains(s.text, payload[:24]) {
					t.Errorf("%s (%d bytes): the base64 payload is inspected as text", c.name, len(payload))
				}
			}
		}
	}
	// A text document is inspected as the text it holds.
	p, err := parseRequest(FormatBedrockConverse, []byte(`{"messages":[{"role":"user","content":[{"document":{"format":"txt","name":"notes","source":{"bytes":"`+note+`"}}}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range p.segments {
		found = found || s.text == "meeting notes for monday"
	}
	if !found || len(p.parts) != 0 {
		t.Errorf("a txt document must be inspected as text: parts %+v segments %d", partsOf(p), len(p.segments))
	}
}

// A media block that points at a remote object is a part that is never
// fetched: it follows the multimodal policy for unresolved parts.
func TestVendorMediaReferencesAreUnresolvedParts(t *testing.T) {
	for _, c := range []struct {
		name, body, wantRef, wantType string
		f                             Format
		wantDir                       domain.Direction
	}{
		{"bedrock s3 video", `{"messages":[{"role":"user","content":[{"video":{"format":"mp4","source":{"s3Location":{"uri":"s3://bucket/key.mp4","bucketOwner":"111122223333"}}}}]}]}`,
			"s3://bucket/key.mp4", "video/mp4", FormatBedrockConverse, domain.DirectionPrompt},
		{"bedrock s3 document in a tool result", `{"messages":[{"role":"user","content":[{"toolResult":{"toolUseId":"t","content":[{"document":{"format":"pdf","name":"d","source":{"s3Location":{"uri":"s3://bucket/key.pdf"}}}}]}}]}]}`,
			"s3://bucket/key.pdf", "application/pdf", FormatBedrockConverse, domain.DirectionToolResult},
		{"anthropic url image", `{"messages":[{"role":"user","content":[{"type":"image","source":{"type":"url","url":"https://x.example/a.png"}}]}]}`,
			"https://x.example/a.png", "", FormatAnthropic, domain.DirectionPrompt},
		{"gemini fileData", `{"contents":[{"parts":[{"fileData":{"mimeType":"video/mp4","fileUri":"gs://b/k.mp4"}}]}]}`, "gs://b/k.mp4", "video/mp4", FormatGemini, domain.DirectionPrompt},
	} {
		p, err := parseRequest(c.f, []byte(c.body))
		if err != nil {
			t.Fatal(err)
		}
		if len(p.parts) != 1 || p.parts[0].Ref != c.wantRef || p.parts[0].MediaType != c.wantType || p.parts[0].Direction != c.wantDir || len(p.parts[0].Data) != 0 {
			t.Errorf("%s: parts %+v, want one reference to %s (%s) in %s", c.name, partsOf(p), c.wantRef, c.wantType, c.wantDir)
		}
	}
	e := partsEngine(t, true)
	out := e.Request(t.Context(), Meta{Path: "/model/m/converse"},
		[]byte(`{"messages":[{"role":"user","content":[{"toolResult":{"toolUseId":"t","content":[{"video":{"format":"mp4","source":{"s3Location":{"uri":"s3://bucket/key.mp4"}}}}]}}]}]}`))
	if out.Action != domain.ActionBlock {
		t.Fatalf("a remote file in a tool result cannot be inspected and must block: %v %v", out.Action, out.Reasons)
	}
}

// partsOf lists parts without their bytes, for failure messages.
func partsOf(p *parsed) []string {
	var out []string
	for _, part := range p.parts {
		out = append(out, string(part.Direction)+" "+part.MediaType+" ref="+part.Ref)
	}
	return out
}
