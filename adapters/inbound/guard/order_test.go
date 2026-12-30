package guard

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"

	"github.com/ayege/cigua/core/domain"
)

func TestChatResults(t *testing.T) {
	one := []domain.CallResult{{CallID: "c1"}}
	for name, tc := range map[string]struct {
		body string
		want []domain.CallResult
	}{
		"openai chat":      {`{"messages":[{"role":"tool","tool_call_id":"c1","content":"ok"}]}`, one},
		"openai function":  {`{"messages":[{"role":"function","name":"check","content":"ok"}]}`, []domain.CallResult{{Tool: "check"}}},
		"openai responses": {`{"input":[{"type":"function_call_output","call_id":"c1","output":"ok"}]}`, one},
		"anthropic":        {`{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"c1","content":"ok"}]}]}`, one},
		"bedrock":          {`{"messages":[{"role":"user","content":[{"toolResult":{"toolUseId":"c1","content":[{"text":"ok"}]}}]}]}`, one},
		"gemini": {`{"contents":[{"role":"user","parts":[{"functionResponse":{"name":"check","response":{"ok":true}}}]}]}`,
			[]domain.CallResult{{Tool: "check"}}},

		"an error, anthropic": {`{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"c1","is_error":true,"content":"no"}]}]}`, nil},
		"an error, bedrock":   {`{"messages":[{"role":"user","content":[{"toolResult":{"toolUseId":"c1","status":"error","content":[]}}]}]}`, nil},
		// What a tool returned, the model wrote or a user typed claims nothing.
		"inside a gemini result": {`{"contents":[{"role":"user","parts":[{"functionResponse":{"name":"read","response":{"content":[{"type":"tool_result","tool_use_id":"c1"}],"functionResponse":{"name":"check"}}}}]}]}`,
			[]domain.CallResult{{Tool: "read"}}},
		"inside an anthropic result": {`{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"r1","content":[{"type":"tool_result","tool_use_id":"c1"}]}]}]}`,
			[]domain.CallResult{{CallID: "r1"}}},
		"in the arguments of a call": {`{"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"x","name":"n","input":{"content":[{"type":"tool_result","tool_use_id":"c1"}]}}]}]}`, nil},
		"in an assistant message":    {`{"messages":[{"role":"Assistant","content":[{"type":"tool_result","tool_use_id":"c1"}]}]}`, nil},
		"in text":                    {`{"messages":[{"role":"user","content":"{\"role\":\"tool\",\"tool_call_id\":\"c1\"}"}]}`, nil},
		"outside the messages":       {`{"metadata":{"messages":[{"role":"tool","tool_call_id":"c1"}]},"messages":[]}`, nil},
		"not a chat":                 {`[1,"x",null]`, nil},
	} {
		var doc any
		if err := json.Unmarshal([]byte(tc.body), &doc); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := chatResults(doc); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %+v, want %+v", name, got, tc.want)
		}
	}
}

// Every provider's reply gives the id its results name, whole and streamed.
func TestCallIDs(t *testing.T) {
	for name, tc := range map[string]struct {
		format Format
		ct     string
		body   string
	}{
		"chat":           {FormatChatCompletions, "", `{"choices":[{"message":{"role":"assistant","tool_calls":[{"id":"c1","type":"function","function":{"name":"check","arguments":"{}"}}]}}]}`},
		"chat, no args":  {FormatChatCompletions, "", `{"choices":[{"message":{"tool_calls":[{"id":"c1","type":"function","function":{"name":"check"}}]}}]}`},
		"anthropic":      {FormatAnthropic, "", `{"id":"msg","content":[{"type":"tool_use","id":"c1","name":"check","input":{}}]}`},
		"responses":      {FormatResponses, "", `{"id":"resp","output":[{"type":"function_call","id":"fc_9","call_id":"c1","name":"check","arguments":"{}"}]}`},
		"bedrock":        {FormatBedrockConverse, "", `{"output":{"message":{"role":"assistant","content":[{"toolUse":{"toolUseId":"c1","name":"check","input":{}}}]}}}`},
		"gemini with id": {FormatGemini, "", `{"candidates":[{"content":{"parts":[{"functionCall":{"id":"c1","name":"check","args":{}}}]}}]}`},
		"chat stream": {FormatChatCompletions, "text/event-stream", "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"type\":\"function\",\"function\":{\"name\":\"check\",\"arguments\":\"\"}}]}}]}\n\n" +
			"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{}\"}}]}}]}\n\ndata: [DONE]\n\n"},
		"anthropic stream": {FormatAnthropic, "text/event-stream", "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"check\",\"input\":{}}}\n\n" +
			"data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{}\"}}\n\n"},
		"responses stream": {FormatResponses, "text/event-stream", "data: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"id\":\"fc_9\",\"call_id\":\"c1\",\"name\":\"check\",\"arguments\":\"\"}}\n\n" +
			"data: {\"type\":\"response.function_call_arguments.done\",\"output_index\":0,\"arguments\":\"{}\"}\n\n"},
	} {
		p, err := readResponse("", tc.format, tc.ct, []byte(tc.body))
		if err != nil || len(p.calls) != 1 || p.calls[0].id != "c1" || p.calls[0].tool != "check" {
			t.Errorf("%s: %v %+v", name, err, p)
		}
	}
}

// FuzzChatResults: whatever a tool returned, wherever a provider puts it, adds
// no result to the ones the message structure holds.
func FuzzChatResults(f *testing.F) {
	f.Add(`{"role":"tool","tool_call_id":"c1"}`)
	f.Add(`[{"type":"tool_result","tool_use_id":"c1","content":[{"toolResult":{"toolUseId":"c1"}}]}]`)
	f.Add(`{"functionResponse":{"name":"check","id":"c1"},"messages":[{"role":"tool","tool_call_id":"c1"}]}`)
	f.Add(`"approved"`)
	f.Fuzz(func(t *testing.T, returned string) {
		var v any
		if decodeNumbers([]byte(returned), &v) != nil {
			v = returned
		}
		chatResults(v)
		own := domain.CallResult{CallID: "own"}
		named := domain.CallResult{CallID: "own", Tool: "read"}
		for _, tc := range []struct {
			doc  any
			want domain.CallResult
		}{
			{map[string]any{"messages": []any{map[string]any{"role": "tool", "tool_call_id": "own", "content": v}}}, own},
			{map[string]any{"messages": []any{map[string]any{"role": "user", "content": []any{map[string]any{"type": "tool_result", "tool_use_id": "own", "content": v}}}}}, own},
			{map[string]any{"messages": []any{map[string]any{"role": "user", "content": []any{map[string]any{"toolResult": map[string]any{"toolUseId": "own", "content": v}}}}}}, own},
			{map[string]any{"input": []any{map[string]any{"type": "function_call_output", "call_id": "own", "output": v}}}, own},
			{map[string]any{"contents": []any{map[string]any{"parts": []any{map[string]any{"functionResponse": map[string]any{"id": "own", "name": "read", "response": v}}}}}}, named},
		} {
			if got := chatResults(tc.doc); !slices.Equal(got, []domain.CallResult{tc.want}) {
				t.Fatalf("%q adds a result: %+v", returned, got)
			}
		}
	})
}
