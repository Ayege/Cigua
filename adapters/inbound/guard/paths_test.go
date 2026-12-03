package guard

import (
	"context"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

// Routes match the path an upstream reads: without path parameters, with
// percent-escapes decoded, without dot segments and repeated slashes.
func TestProviderRoutesMatchNormalizedPaths(t *testing.T) {
	for path, want := range map[string]Format{
		"/v1/chat/completions;x=1":                             FormatChatCompletions,
		"/v1;a=b/chat;c/completions":                           FormatChatCompletions,
		"/v1/chat%2Fcompletions":                               FormatChatCompletions,
		"/v1/chat%2fcompletions/":                              FormatChatCompletions,
		"/v1/chat//completions":                                FormatChatCompletions,
		"/v1/./chat/completions":                               FormatChatCompletions,
		"/v1/x/../chat/completions":                            FormatChatCompletions,
		"/v1/%63hat/completions":                               FormatChatCompletions,
		"/V1/Chat/Completions":                                 FormatChatCompletions,
		"/v1beta/models/g%3AgenerateContent":                   FormatGemini,
		"/v1beta/models/g%3astreamGenerateContent?alt=sse":     FormatGemini,
		"/model/x;v=1/converse-stream;y=2":                     FormatBedrockConverse,
		"/model/arn%3Aaws%3Abedrock%3Aprofile%2Fnova/converse": FormatBedrockConverse,
		"/model/x/converse#frag":                               FormatBedrockConverse,
		// What still does not match is read as a generic JSON API.
		"/x?y=/chat/completions":    FormatJSON,
		"/x#/chat/completions":      FormatJSON,
		"/v1/chat/completions%3Fx":  FormatJSON,
		"/v1/chat%252Fcompletions":  FormatJSON,
		"/v1/chat/completions/../x": FormatJSON,
		"/v1/messages/batches":      FormatJSON,
		"/v1/chat/completions;x/y":  FormatJSON,
	} {
		if got := DetectFormat(path, []byte(`{}`)); got != want {
			t.Errorf("%s -> %s, want %s", path, got, want)
		}
	}
}

func TestModelFromNormalizedPath(t *testing.T) {
	for path, want := range map[string]string{
		"/v1beta/models/g%3AgenerateContent":                   "g",
		"/v1beta/Models/g:generateContent":                     "g",
		"/model/x;v=1/converse-stream;y=2":                     "x",
		"/Model/x/Converse":                                    "x",
		"/model/arn%3Aaws%3Abedrock%3Aprofile%2Fnova/converse": "arn:aws:bedrock:profile/nova",
		"/openai/deployments/prod-4o;x/chat/completions":       "prod-4o",
	} {
		if got := modelFromPath(path); got != want {
			t.Errorf("%s -> %q, want %q", path, got, want)
		}
	}
}

// The stream verb is read from the last segment of a provider path only.
func TestStreamVerbIsOnTheLastSegment(t *testing.T) {
	for path, want := range map[string]bool{
		"/model/x/converse-stream":                                                   true,
		"/model/x/invoke-with-response-stream":                                       true,
		"/model/x/converse-stream;y=2":                                               true,
		"/v1beta/models/g:streamGenerateContent?alt=sse":                             true,
		"/v1beta/models/g%3AstreamGenerateContent":                                   true,
		"/v1/projects/p/locations/us/publishers/anthropic/models/c:streamRawPredict": true,
		"/model/x/converse":                                                          false,
		"/model/a:streamer/converse":                                                 false,
		"/model/x-stream/invoke":                                                     false,
		"/v1beta/models/g:generateContent?x=:stream":                                 false,
		"/v1beta/models/g:generateContent#:stream":                                   false,
		"/v1/tenants/a:streams/chat/completions":                                     false,
		"/api/x:stream":                                                              false,
		"/api/my-stream":                                                             false,
	} {
		e, _ := newEngine(t)
		out := e.Request(context.Background(), Meta{Path: path}, []byte(`{"messages":[{"role":"user","content":[{"text":"hi"}]}]}`))
		if out.Stream != want {
			t.Errorf("%s (%s): stream %v, want %v", path, out.Format, out.Stream, want)
		}
	}
	e, _ := newEngine(t)
	if out := e.Request(context.Background(), Meta{Path: "/v1/chat/completions"}, []byte(`{"stream":true,"messages":[{"role":"user","content":"hi"}]}`)); !out.Stream {
		t.Error("the body's stream flag must still be read")
	}
}

// A path that matches no route keeps the strict reading: every string is
// inspected, also under keys that hold constants in the known formats.
func TestUnmatchedPathIsInspectedStrictly(t *testing.T) {
	e, rd := newEngine(t)
	out := e.Request(context.Background(), Meta{Path: "/v1/chat%252Fcompletions"}, []byte(`{"messages":[{"role":"user","content":"hi","type":"a.b@x.com"}]}`))
	if out.Format != FormatJSON || out.Action != domain.ActionRedact {
		t.Fatalf("format %s action %v, want json and a redaction", out.Format, out.Action)
	}
	if !strings.Contains(strings.Join(rd.seen[domain.DirectionPrompt], " "), "a.b@x.com") {
		t.Fatalf("a string under a structural key was not inspected: %v", rd.seen)
	}
}
