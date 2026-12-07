package guard

import (
	"context"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

// B149: a document that is one JSON string is text. It is inspected, and a
// redaction rewrites it as a JSON string.
func TestTopLevelJSONStringIsRedactedInPlace(t *testing.T) {
	cases := []struct {
		name     string
		response bool
		body     string
		want     string
	}{
		{"request", false, `"mail me at a.b@x.com"`, `"mail me at [REDACTED]"`},
		{"reply", true, `"mail me at a.b@x.com"`, `"mail me at [REDACTED]"`},
		{"request with white space", false, " \"mail me at a.b@x.com\"\n", `"mail me at [REDACTED]"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, _ := newEngine(t)
			m := Meta{Path: "/v1/chat/completions"}
			var out Outcome
			if c.response {
				out = e.Response(context.Background(), m, FormatChatCompletions, "application/json", []byte(c.body))
			} else {
				out = e.Request(context.Background(), m, []byte(c.body))
			}
			if out.Action != domain.ActionRedact || !out.Mutated || string(out.Body) != c.want {
				t.Fatalf("got %v mutated=%v body %s, want redact to %s (%v)", out.Action, out.Mutated, out.Body, c.want, out.Reasons)
			}
		})
	}
}

// B149: on a route the guard reads as text, a body that is JSON strings is
// also inspected as the text a JSON reader decodes from it.
func TestTextBodyOfJSONStringsIsDecoded(t *testing.T) {
	cases := []struct {
		name, body string
	}{
		{"one string", `"` + esc(inj) + `"`},
		{"one string after a BOM", "\uFEFF\"" + esc(inj) + `"`},
		{"NDJSON string lines", `"hello"` + "\n" + `"` + esc(inj) + `"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, _ := newEngine(t)
			out := e.Response(context.Background(), Meta{Path: "/x"}, FormatText, "application/json", []byte(c.body))
			if out.Action != domain.ActionBlock {
				t.Fatalf("reply: action %v, want block (%v)", out.Action, out.Reasons)
			}
			out = e.Request(context.Background(), Meta{Path: "/x"}, []byte(c.body))
			if out.Action != domain.ActionBlock {
				t.Fatalf("request: action %v, want block (%v)", out.Action, out.Reasons)
			}
		})
	}
}
