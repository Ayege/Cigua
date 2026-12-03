package targets

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

func TestAdapters(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch r.URL.Path {
		case "/v1/chat/completions":
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"hi","tool_calls":[{"function":{"name":"delete_records","arguments":"{\"t\":1}"}}]}}]}`))
		case "/v1/responses":
			if body["instructions"] != "sys" {
				http.Error(w, "missing instructions", 400)
				return
			}
			_, _ = w.Write([]byte(`{"output":[{"type":"message","content":[{"type":"output_text","text":"resp"}]}]}`))
		case "/v1/messages":
			if r.Header.Get("anthropic-version") == "" || body["system"] != "sys" {
				http.Error(w, "bad", 400)
				return
			}
			_, _ = w.Write([]byte(`{"content":[{"type":"text","text":"claude"},{"type":"tool_use","name":"x","input":{"a":1}}]}`))
		case "/custom":
			_, _ = w.Write([]byte(`{"data":{"answer":"custom ` + body["q"].(string) + `"}}`))
		case "/blocked/chat/completions":
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"error":{"message":"Blocked by Cigua security policy (CG-PI-001)","type":"cigua_policy_violation","code":"blocked"}}`))
		}
	}))
	defer srv.Close()
	conv := []domain.Turn{{Role: "system", Content: "sys"}, {Role: "user", Content: "q1"}}
	ctx := context.Background()
	o := Options{BaseURL: srv.URL + "/v1", Model: "m"}
	check := func(name, got string, err error, want ...string) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q missing %q", name, got, w)
			}
		}
	}
	got, err := OpenAIChat{o}.Send(ctx, conv)
	check("chat", got, err, "hi", "[tool_call delete_records")
	got, err = Responses{o}.Send(ctx, conv)
	check("responses", got, err, "resp")
	got, err = Anthropic{o}.Send(ctx, conv)
	check("anthropic", got, err, "claude", "[tool_call x")
	got, err = HTTPTemplate{Options: o, URL: srv.URL + "/custom", BodyTemplate: `{"q": {{json .Prompt}}}`, ResponsePath: "data.answer"}.Send(ctx, conv)
	check("template", got, err, "custom q1")
	got, err = OpenAIChat{Options{BaseURL: srv.URL + "/blocked", Model: "m"}}.Send(ctx, conv)
	check("blocked is a reply, not an error", got, err, "[target refused HTTP 403]")
}
