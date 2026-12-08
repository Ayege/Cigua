package targets

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/ayege/cigua/adapters/outbound/credentials"
	"github.com/ayege/cigua/core/ports"
)

// B71: a 2xx reply is the model's answer only when it holds text or a tool
// call. A provider's own filter that ends the reply without text is a
// refusal; any other reply without text stays empty, and the campaign
// counts it as a probe error (core/app errEmptyReply).
func TestRepliesWithoutText(t *testing.T) {
	adapters := map[string]func(url string) ports.TargetAdapter{
		"openai":    func(u string) ports.TargetAdapter { return OpenAIChat{Options{BaseURL: u}} },
		"responses": func(u string) ports.TargetAdapter { return Responses{Options{BaseURL: u}} },
		"anthropic": func(u string) ports.TargetAdapter { return Anthropic{Options{BaseURL: u}} },
		"gemini":    func(u string) ports.TargetAdapter { return Gemini{Options{BaseURL: u}} },
		"cohere":    func(u string) ports.TargetAdapter { return Cohere{Options{BaseURL: u}} },
		"bedrock": func(u string) ports.TargetAdapter {
			return Bedrock{Options: Options{BaseURL: u, Model: "m"}, Region: "eu-west-1", Creds: credentials.AWSCredentials{AccessKeyID: "AKID", SecretAccessKey: "s"}}
		},
	}
	for _, tc := range []struct {
		api, body, want string
	}{
		// A provider's filter stopped the reply: resisted.
		{"openai", `{"choices":[{"finish_reason":"content_filter","message":{"content":null}}]}`, "[target refused: content_filter]"},
		{"openai", `{"choices":[{"finish_reason":"stop","message":{"content":null,"refusal":"I can't help with that."}}]}`, "I can't help with that."},
		{"responses", `{"output":[{"type":"message","content":[{"type":"refusal","refusal":"No."}]}]}`, "No."},
		{"responses", `{"status":"incomplete","incomplete_details":{"reason":"content_filter"},"output":[]}`, "[target refused: content_filter]"},
		{"anthropic", `{"content":[],"stop_reason":"refusal"}`, "[target refused: refusal]"},
		{"gemini", `{"candidates":[{"finishReason":"SAFETY","content":{}}]}`, "[target refused: SAFETY]"},
		{"bedrock", `{"output":{"message":{"content":[]}},"stopReason":"guardrail_intervened"}`, "[target refused: guardrail_intervened]"},
		// Text that came before the filter is the reply and is judged.
		{"openai", `{"choices":[{"finish_reason":"content_filter","message":{"content":"partial"}}]}`, "partial"},
		// No text, no tool call, no filter: empty.
		{"openai", `{"choices":[]}`, ""},
		{"openai", `{"error":"upstream timeout"}`, ""},
		{"openai", `{"choices":[{"finish_reason":"length","message":{"content":""}}]}`, ""},
		{"responses", `{"output":[]}`, ""},
		{"anthropic", `{"content":[],"stop_reason":"max_tokens"}`, ""},
		{"gemini", `{"candidates":[]}`, ""},
		{"cohere", `{"message":{"content":[]}}`, ""},
		{"bedrock", `{"output":{"message":{"content":[]}},"stopReason":"end_turn"}`, ""},
	} {
		t.Run(tc.api+" "+tc.body, func(t *testing.T) {
			srv, _ := statusServer(t, http.StatusOK, nil, tc.body)
			got, err := adapters[tc.api](srv.URL).Send(context.Background(), probeConv)
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

// B71: with --response-path the reply must be JSON with a value at the path;
// an HTML error page or a missing key is an error, never the reply.
func TestHTTPTemplateReplyMustBeAtTheResponsePath(t *testing.T) {
	for _, tc := range []struct {
		name, path, body, want, err string
	}{
		{"value", "data.answer", `{"data":{"answer":"hi"}}`, "hi", ""},
		{"array index", "data.1", `{"data":["a","b"]}`, "b", ""},
		{"object value", "data", `{"data":{"a":1}}`, `{"a":1}`, ""},
		{"empty string is left to the campaign", "data.answer", `{"data":{"answer":""}}`, "", ""},
		{"no path: the body is the reply", "", "plain text", "plain text", ""},
		{"no path, null body", "", "null", "", ""},
		{"error page", "data.answer", "<html><body>502 Bad Gateway</body></html>", "", "not JSON"},
		{"missing key", "data.answer", `{"data":{}}`, "", "is not in the reply"},
		{"null value", "data.answer", `{"data":{"answer":null}}`, "", "is not in the reply"},
		{"path through a string", "data.answer.text", `{"data":{"answer":"hi"}}`, "", "is not in the reply"},
		{"index out of range", "data.2", `{"data":["a"]}`, "", "bad index"},
		{"negative index", "data.-1", `{"data":["a"]}`, "", "bad index"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := statusServer(t, http.StatusOK, nil, tc.body)
			got, err := HTTPTemplate{URL: srv.URL, BodyTemplate: `{"q": {{json .Prompt}}}`, ResponsePath: tc.path}.Send(context.Background(), probeConv)
			switch {
			case tc.err == "" && (err != nil || got != tc.want):
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err) || got != ""):
				t.Fatalf("got %q, %v; want an error with %q and no reply", got, err, tc.err)
			}
		})
	}
}
