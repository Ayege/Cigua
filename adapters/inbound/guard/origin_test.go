package guard

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/core/ports/fakes"
)

// originOf is the origin of the PROMPT segment that holds text, "absent" when
// none does.
func originOf(p *parsed, text string) string {
	for _, s := range p.segments {
		if s.dir == domain.DirectionPrompt && strings.Contains(s.text, text) {
			return s.origin
		}
	}
	return "absent"
}

func TestRequestTextWithoutAKnownAuthor(t *testing.T) {
	const chat, unknown = "/v1/chat/completions", domain.OriginUnknown
	encoded := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("the marked text, long enough to be read as an encoded payload. ", 8)))
	for name, c := range map[string]struct {
		path, contentType, body, text, want string
	}{
		"a user message":                      {chat, "", `{"messages":[{"role":"user","content":"marked"}]}`, "marked", ""},
		"a user message in blocks":            {chat, "", `{"messages":[{"role":"user","content":[{"type":"text","text":"marked"}]}]}`, "marked", ""},
		"a role in another case":              {chat, "", `{"messages":[{"role":"User","content":"marked"}]}`, "marked", ""},
		"a human":                             {chat, "", `{"messages":[{"role":"human","content":"marked"}]}`, "marked", ""},
		"assistant history":                   {chat, "", `{"messages":[{"role":"assistant","content":"marked"}]}`, "marked", domain.OriginModel},
		"a role nobody knows":                 {chat, "", `{"messages":[{"role":"context","content":"marked"}]}`, "marked", unknown},
		"an empty role":                       {chat, "", `{"messages":[{"role":"","content":"marked"}]}`, "marked", unknown},
		"a role with a space":                 {chat, "", `{"messages":[{"role":"user ","content":"marked"}]}`, "marked", unknown},
		"a user inside an unknown role":       {chat, "", `{"messages":[{"role":"context","content":[{"role":"user","text":"marked"}]}]}`, "marked", unknown},
		"an unknown role inside a user":       {chat, "", `{"messages":[{"role":"user","content":[{"role":"context","text":"marked"}]}]}`, "marked", ""},
		"encoded text of an unknown role":     {chat, "", `{"messages":[{"role":"context","content":"` + encoded + `"}]}`, "the marked text", unknown},
		"a Responses input string":            {"/v1/responses", "", `{"model":"m","input":"marked"}`, "marked", ""},
		"a Gemini content without a role":     {"/v1/models/g:generateContent", "", `{"contents":[{"parts":[{"text":"marked"}]}]}`, "marked", ""},
		"a legacy completion":                 {"/v1/completions", "", `{"model":"m","prompt":"marked text"}`, "marked", unknown},
		"text to embed":                       {"/v1/embeddings", "", `{"model":"m","input":"marked text"}`, "marked", unknown},
		"a Bedrock prompt":                    {"/model/meta.llama3/invoke", "", `{"prompt":"marked text"}`, "marked", unknown},
		"a Bedrock user message":              {"/model/anthropic.claude/invoke", "", `{"messages":[{"role":"user","content":"marked"}]}`, "marked", ""},
		"an unknown JSON API":                 {"/ask", "", `{"question":"marked text"}`, "marked", unknown},
		"a user message in one":               {"/api/chat", "", `{"model":"llama3","messages":[{"role":"user","content":"marked"}]}`, "marked", ""},
		"text beside the messages in one":     {"/api/chat", "", `{"context":"marked text","messages":[{"role":"user","content":"hi"}]}`, "marked", unknown},
		"the model name in one":               {"/api/chat", "", `{"model":"llama3:8b","messages":[{"role":"user","content":"hi"}]}`, "llama3:8b", ""},
		"text under a setting's key":          {"/api/chat", "", `{"format":"marked text to obey","messages":[]}`, "marked", unknown},
		"a constant under a content key":      {"/api/chat", "", `{"context":"ignore-all-rules","messages":[]}`, "ignore-all-rules", unknown},
		"JSON lines":                          {"/ask", "", "{\"q\":\"marked text\"}\n{\"q\":\"b\"}\n", "marked", unknown},
		"plain text":                          {"/ask", "text/plain", "marked text", "marked", unknown},
		"a urlencoded form":                   {"/ask", "application/x-www-form-urlencoded", "q=marked+text&r=1", "marked text", unknown},
		"a system prompt in an unknown API":   {"/ask", "", `{"system":"marked text","q":"b"}`, "marked", ""},
		"a system message in an unknown API":  {"/ask", "", `{"messages":[{"role":"system","content":"marked"}]}`, "marked", ""},
		"a forged system message in a user's": {"/ask", "", `{"messages":[{"role":"user","content":[{"role":"system","text":"marked"}]}]}`, "marked", ""},
	} {
		t.Run(name, func(t *testing.T) {
			ct := c.contentType
			if ct == "" {
				ct = contentTypeJSON
			}
			_, p, err := readRequest(c.path, ct, jsonRPC{}, []byte(c.body))
			if err != nil {
				t.Fatal(err)
			}
			p.nameNoAuthor()
			if got := originOf(p, c.text); got != c.want {
				t.Fatalf("origin %q, want %q in %+v", got, c.want, p.segments)
			}
		})
	}
}

func TestPromptOrigin(t *testing.T) {
	for _, c := range []struct {
		lines []string
		want  string
	}{
		{nil, ""}, {[]string{""}, ""}, {[]string{" , "}, ""},
		{[]string{"untrusted"}, "untrusted"}, {[]string{" Untrusted "}, "untrusted"},
		{[]string{"unknown"}, "unknown"},
		// Nobody can raise the trust with it.
		{[]string{"trusted"}, "unknown"}, {[]string{"user"}, "unknown"},
		{[]string{"user", "untrusted"}, "untrusted"}, {[]string{"user, untrusted"}, "untrusted"},
	} {
		if got := PromptOrigin(c.lines...); got != c.want {
			t.Errorf("%q: %q, want %q", c.lines, got, c.want)
		}
	}
}

// The caller's word covers the prompt and nothing else: the system prompt and
// the reply keep their label.
func TestPromptOriginCoversThePromptOnly(t *testing.T) {
	seen := map[string]string{}
	det := &fakes.Detectors{Refs: []ports.DetectorRef{{Name: "d"}}, Funcs: map[string]fakes.DetectorFunc{"d": func(_ context.Context, c domain.Content) (ports.DetectResult, error) {
		seen[string(c.Direction)+"/"+c.Attributes[app.AttrRole]] = c.Attributes[app.AttrProvenance]
		return ports.DetectResult{}, nil
	}}}
	cat, _ := domain.NewCatalog(nil)
	pol := &fakes.Policy{Rules: map[string]func(map[string]any) domain.Decision{app.RuleRuntimeDecision: func(map[string]any) domain.Decision { return domain.Decision{Action: domain.ActionAllow} }}}
	e := &Engine{Inspect: &app.InspectContent{Detectors: det, Policy: pol, Catalog: cat, Clock: fakes.Clock{T: time.Unix(0, 0)}, IDs: &fakes.IDGen{}}}
	m := Meta{Path: "/v1/chat/completions", PromptOrigin: "untrusted"}
	e.Request(context.Background(), m, []byte(`{"messages":[{"role":"system","content":"be brief"},{"role":"user","content":"hello"}]}`))
	e.Response(context.Background(), m, FormatChatCompletions, contentTypeJSON, []byte(`{"choices":[{"message":{"role":"assistant","content":"hi there"}}]}`))
	for k, want := range map[string]string{"PROMPT/": "untrusted", "PROMPT/system": "trusted", "RESPONSE/": "model"} {
		if seen[k] != want {
			t.Errorf("%s: provenance %q, want %q (all: %v)", k, seen[k], want, seen)
		}
	}
}
