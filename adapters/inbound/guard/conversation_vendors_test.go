package guard

import (
	"context"
	"fmt"
	"testing"
)

// Session assessment across turns needs the conversation fingerprint for
// every chat format, not only the OpenAI and Anthropic ones.
func TestConversationFingerprintForVendorFormats(t *testing.T) {
	for _, c := range []struct {
		name, path, user, reply string
		want                    Format
	}{
		{"bedrock converse", "/model/m/converse", `{"role":"user","content":[{"text":%q}]}`, `{"role":"assistant","content":[{"text":%q}]}`, FormatBedrockConverse},
		{"bedrock invoke", "/model/anthropic.claude/invoke", `{"role":"user","content":%q}`, `{"role":"assistant","content":%q}`, FormatBedrockInvoke},
		{"gemini", "/v1beta/models/g:generateContent", `{"role":"user","parts":[{"text":%q}]}`, `{"role":"model","parts":[{"text":%q}]}`, FormatGemini},
		{"cohere", "/v2/chat", `{"role":"user","content":%q}`, `{"role":"assistant","content":%q}`, FormatCohere},
	} {
		t.Run(c.name, func(t *testing.T) {
			key := "messages"
			if c.want == FormatGemini {
				key = "contents"
			}
			fp := func(agent string, turns ...string) string {
				body := ""
				for i, text := range turns {
					tpl := c.user
					if i%2 == 1 {
						tpl = c.reply
					}
					if i > 0 {
						body += ","
					}
					body += fmt.Sprintf(tpl, text)
				}
				e, _ := newEngine(t)
				out := e.Request(context.Background(), Meta{Path: c.path, Route: "r", Agent: agent}, []byte(`{"`+key+`":[`+body+`]}`))
				if out.Format != c.want {
					t.Fatalf("format %s, want %s", out.Format, c.want)
				}
				return out.Conversation
			}
			if got := fp("spiffe://a", "first question"); got != "" {
				t.Fatalf("a first turn has no fingerprint (no reply yet): %q", got)
			}
			turn2 := fp("spiffe://a", "first question", "first answer", "second")
			turn3 := fp("spiffe://a", "first question", "first answer", "second", "ok", "third")
			if turn2 == "" || turn2 != turn3 {
				t.Fatalf("fingerprint not stable across turns: %q %q", turn2, turn3)
			}
			if fp("spiffe://a", "first question", "another answer", "second") == turn2 {
				t.Fatal("same opener, different reply: must be another conversation")
			}
			if fp("spiffe://b", "first question", "first answer", "second") == turn2 {
				t.Fatal("another identity must not share the conversation")
			}
		})
	}
}

// Embedding and rerank calls share these formats but are batches of
// documents, not conversations.
func TestEmbeddingBatchesHaveNoConversation(t *testing.T) {
	for path, body := range map[string]string{
		"/model/cohere.embed-english-v3/invoke": `{"texts":["first document","second document"],"input_type":"search_document"}`,
		"/v2/embed":                             `{"model":"embed-v4","texts":["first document","second document","third"]}`,
		"/v2/rerank":                            `{"model":"rerank-v3","query":"what is it","documents":["first document","second document"],"top_n":2,"x":"another text"}`,
		"/v1beta/models/e:embedContent":         `{"content":{"parts":[{"text":"first document"},{"text":"second document"}]}}`,
		"/v1beta/models/e:batchEmbedContents":   `{"requests":[{"content":{"parts":[{"text":"first document"}]}},{"content":{"parts":[{"text":"second document"}]}}]}`,
	} {
		e, _ := newEngine(t)
		if out := e.Request(context.Background(), Meta{Path: path, Route: "r", Agent: "spiffe://a"}, []byte(body)); out.Conversation != "" {
			t.Errorf("%s: an embedding batch got a conversation fingerprint", path)
		}
	}
}
