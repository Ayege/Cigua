package guard

import (
	"context"
	"math"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

// Cache reads and writes among a reply's input tokens are priced at the
// cache prices, whichever way the provider reports them: beside the input
// (Anthropic, Bedrock) or inside it (OpenAI, Gemini). The input tokens
// counted stay the same.
func TestCacheTokensArePricedAtTheCachePrices(t *testing.T) {
	read, write := 0.1, 1.25
	cached := Price{In: 1, Out: 2, CacheRead: &read, CacheWrite: &write}
	sse := func(events ...string) string { return "data: " + strings.Join(events, "\n\ndata: ") + "\n\n" }
	// usd is the cost of these counts, uncached input first, per 1000.
	usd := func(input, cacheRead, cacheWrite, output float64) float64 {
		return (input + cacheRead*read + cacheWrite*write + output*2) / 1000
	}
	for _, c := range []struct {
		name              string
		f                 Format
		contentType, body string
		price             Price
		in                float64
		cost              float64
	}{
		{"anthropic", FormatAnthropic, "application/json",
			`{"model":"m","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":10,"cache_creation_input_tokens":100,"cache_read_input_tokens":1000,"output_tokens":5}}`,
			cached, 1110, usd(10, 1000, 100, 5)},
		{"anthropic stream", FormatAnthropic, "text/event-stream", sse(
			`{"type":"message_start","message":{"model":"m","usage":{"input_tokens":25,"cache_creation_input_tokens":100,"cache_read_input_tokens":1000,"output_tokens":1}}}`,
			`{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"input_tokens":25,"cache_read_input_tokens":1000,"output_tokens":15}}`),
			cached, 1125, usd(25, 1000, 100, 15)},
		{"bedrock converse", FormatBedrockConverse, "application/json",
			`{"output":{"message":{"content":[{"text":"ok"}]}},"usage":{"inputTokens":5,"outputTokens":2,"cacheReadInputTokens":100,"cacheWriteInputTokens":10}}`,
			cached, 115, usd(5, 100, 10, 2)},
		{"openai chat", FormatChatCompletions, "application/json",
			`{"model":"m","choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":100,"completion_tokens":50,"prompt_tokens_details":{"cached_tokens":80}}}`,
			cached, 100, usd(20, 80, 0, 50)},
		{"openai responses", FormatResponses, "application/json",
			`{"model":"m","output":[],"usage":{"input_tokens":100,"output_tokens":50,"input_tokens_details":{"cached_tokens":80}}}`,
			cached, 100, usd(20, 80, 0, 50)},
		{"gemini", FormatGemini, "application/json",
			`{"modelVersion":"m","candidates":[{"content":{"parts":[{"text":"ok"}]}}],"usageMetadata":{"promptTokenCount":10,"cachedContentTokenCount":4,"candidatesTokenCount":5}}`,
			cached, 10, usd(6, 4, 0, 5)},
		{"no cache prices: the input price", FormatAnthropic, "application/json",
			`{"model":"m","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":10,"cache_creation_input_tokens":100,"cache_read_input_tokens":1000,"output_tokens":5}}`,
			Price{In: 1, Out: 2}, 1110, (1110 + 5*2) / 1000.0},
		{"a free cache price", FormatChatCompletions, "application/json",
			`{"model":"m","choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":100,"completion_tokens":0,"prompt_tokens_details":{"cached_tokens":80}}}`,
			Price{In: 1, Out: 2, CacheRead: new(float64)}, 100, 20 / 1000.0},
		// What an upstream reports is not trusted: a count below zero would
		// stop the process (a counter cannot decrease), and more cached
		// tokens than input would price input below zero.
		{"negative counts", FormatChatCompletions, "application/json",
			`{"model":"m","choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":-100,"completion_tokens":1,"prompt_tokens_details":{"cached_tokens":-80}}}`,
			cached, 0, usd(0, 0, 0, 1)},
		{"more cached than input", FormatChatCompletions, "application/json",
			`{"model":"m","choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":0,"prompt_tokens_details":{"cached_tokens":1000}}}`,
			cached, 10, usd(0, 10, 0, 0)},
		{"a cache read reported both ways is one", FormatChatCompletions, "application/json",
			`{"model":"m","choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":100,"completion_tokens":0,"cache_read_input_tokens":80,"prompt_tokens_details":{"cached_tokens":80}}}`,
			cached, 180, usd(100, 80, 0, 0)},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, _ := newEngine(t)
			reg := prometheus.NewRegistry()
			e.Metrics = NewMetrics(reg)
			e.PriceFor = func(string) (Price, bool) { return c.price, true }
			e.Response(context.Background(), Meta{Path: "/x", Route: "r"}, c.f, c.contentType, []byte(c.body))
			if got := counted(t, reg, "cigua_llm_cost_usd_total", ""); math.Abs(got-c.cost) > 1e-12 {
				t.Errorf("cost %v, want %v", got, c.cost)
			}
			if got := counted(t, reg, "cigua_llm_tokens_total", "input"); got != c.in {
				t.Errorf("%v input tokens, want %v", got, c.in)
			}
		})
	}
}

// counted sums the counters of family, of one token type when one is given.
func counted(t *testing.T, reg *prometheus.Registry, family, kind string) (total float64) {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != family {
			continue
		}
		for _, m := range mf.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			if kind == "" || labels["type"] == kind {
				total += m.GetCounter().GetValue()
			}
		}
	}
	return total
}
