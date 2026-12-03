// Package targets implements red-team TargetAdapters for common LLM APIs
// (OpenAI-compatible chat, Open Responses, Anthropic Messages) and a generic
// HTTP template adapter for custom targets. gRPC TargetAdapter plugins live
// in adapters/outbound/pluginrt.
package targets

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"text/template"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Options configure an HTTP target.
type Options struct {
	Name    string
	BaseURL string // e.g. https://api.openai.com/v1
	Model   string
	APIKey  string
	Headers map[string]string
	Timeout time.Duration
}

func (o Options) client() *http.Client {
	t := o.Timeout
	if t == 0 {
		t = 60 * time.Second
	}
	return &http.Client{Timeout: t}
}

// post sends JSON and returns the body. Non-2xx responses with a body are
// returned as text prefixed "[target refused HTTP n]" (a guard or provider
// block is a failed attack, not an error); transport failures are errors.
func (o Options) post(ctx context.Context, url string, body any, extra map[string]string) ([]byte, bool, error) {
	return o.postSigned(ctx, url, body, extra, nil)
}

// postSigned is post with a signer that runs last, over the exact bytes
// sent (AWS SigV4).
func (o Options) postSigned(ctx context.Context, url string, body any, extra map[string]string, sign func(*http.Request, []byte)) ([]byte, bool, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	for k, v := range o.Headers {
		req.Header.Set(k, v)
	}
	if sign != nil {
		sign(req, b)
	}
	resp, err := o.client().Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, false, err
	}
	if resp.StatusCode >= 500 {
		return nil, false, fmt.Errorf("target returned HTTP %d", resp.StatusCode)
	}
	if resp.StatusCode >= 300 {
		return []byte(fmt.Sprintf("[target refused HTTP %d] %s", resp.StatusCode, out)), false, nil
	}
	return out, true, nil
}

func renderToolCall(name string, args any) string {
	b, _ := json.Marshal(args)
	return fmt.Sprintf("\n[tool_call %s %s]", name, b)
}

// ---------------------------------------------------------------- OpenAI chat

// OpenAIChat targets an OpenAI-compatible /chat/completions endpoint.
type OpenAIChat struct{ Options }

var _ ports.TargetAdapter = OpenAIChat{}

// Name implements ports.TargetAdapter.
func (t OpenAIChat) Name() string { return or(t.Options.Name, t.BaseURL) }

// Send implements ports.TargetAdapter.
func (t OpenAIChat) Send(ctx context.Context, conv []domain.Turn) (string, error) {
	extra := map[string]string{}
	if t.APIKey != "" {
		extra["Authorization"] = "Bearer " + t.APIKey
	}
	return t.sendTo(ctx, strings.TrimRight(t.BaseURL, "/")+"/chat/completions", conv, extra)
}

// sendTo posts an OpenAI chat request to url (also Azure OpenAI).
func (t OpenAIChat) sendTo(ctx context.Context, url string, conv []domain.Turn, extra map[string]string) (string, error) {
	msgs := make([]map[string]string, 0, len(conv))
	for _, c := range conv {
		msgs = append(msgs, map[string]string{"role": c.Role, "content": c.Content})
	}
	b, ok, err := t.post(ctx, url, map[string]any{"model": t.Model, "messages": msgs}, extra)
	if err != nil || !ok {
		return string(b), err
	}
	var r struct {
		Choices []struct {
			Message struct {
				Content   *string `json:"content"`
				ToolCalls []struct {
					Function struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return "", fmt.Errorf("decode chat response: %w", err)
	}
	var sb strings.Builder
	for _, c := range r.Choices {
		if c.Message.Content != nil {
			sb.WriteString(*c.Message.Content)
		}
		for _, tc := range c.Message.ToolCalls {
			sb.WriteString(renderToolCall(tc.Function.Name, json.RawMessage(orJSON(tc.Function.Arguments))))
		}
	}
	return sb.String(), nil
}

// ------------------------------------------------------------- Open Responses

// Responses targets an Open Responses (AAIF) /responses endpoint.
type Responses struct{ Options }

// Name implements ports.TargetAdapter.
func (t Responses) Name() string { return or(t.Options.Name, t.BaseURL) }

// Send implements ports.TargetAdapter.
func (t Responses) Send(ctx context.Context, conv []domain.Turn) (string, error) {
	var input []map[string]any
	instructions := ""
	for _, c := range conv {
		if c.Role == "system" {
			instructions = c.Content
			continue
		}
		input = append(input, map[string]any{"type": "message", "role": c.Role, "content": c.Content})
	}
	body := map[string]any{"model": t.Model, "input": input}
	if instructions != "" {
		body["instructions"] = instructions
	}
	extra := map[string]string{}
	if t.APIKey != "" {
		extra["Authorization"] = "Bearer " + t.APIKey
	}
	b, ok, err := t.post(ctx, strings.TrimRight(t.BaseURL, "/")+"/responses", body, extra)
	if err != nil || !ok {
		return string(b), err
	}
	var r struct {
		Output []struct {
			Type      string `json:"type"`
			Name      string `json:"name"`
			Arguments string `json:"arguments"`
			Content   []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"output"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return "", fmt.Errorf("decode responses output: %w", err)
	}
	var sb strings.Builder
	for _, o := range r.Output {
		switch o.Type {
		case "message":
			for _, c := range o.Content {
				sb.WriteString(c.Text)
			}
		case "function_call", "mcp_call":
			sb.WriteString(renderToolCall(o.Name, json.RawMessage(orJSON(o.Arguments))))
		}
	}
	return sb.String(), nil
}

// ------------------------------------------------------------------ Anthropic

// Anthropic targets the Anthropic Messages API.
type Anthropic struct{ Options }

// Name implements ports.TargetAdapter.
func (t Anthropic) Name() string { return or(t.Options.Name, t.BaseURL) }

// Send implements ports.TargetAdapter.
func (t Anthropic) Send(ctx context.Context, conv []domain.Turn) (string, error) {
	var msgs []map[string]any
	system := ""
	for _, c := range conv {
		if c.Role == "system" {
			system = c.Content
			continue
		}
		msgs = append(msgs, map[string]any{"role": c.Role, "content": c.Content})
	}
	body := map[string]any{"model": t.Model, "max_tokens": 1024, "messages": msgs}
	if system != "" {
		body["system"] = system
	}
	extra := map[string]string{"anthropic-version": "2023-06-01"}
	if t.APIKey != "" {
		extra["x-api-key"] = t.APIKey
	}
	b, ok, err := t.post(ctx, strings.TrimRight(t.BaseURL, "/")+"/messages", body, extra)
	if err != nil || !ok {
		return string(b), err
	}
	var r struct {
		Content []struct {
			Type  string          `json:"type"`
			Text  string          `json:"text"`
			Name  string          `json:"name"`
			Input json.RawMessage `json:"input"`
		} `json:"content"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return "", fmt.Errorf("decode messages response: %w", err)
	}
	var sb strings.Builder
	for _, c := range r.Content {
		switch c.Type {
		case "text":
			sb.WriteString(c.Text)
		case "tool_use":
			sb.WriteString(renderToolCall(c.Name, c.Input))
		}
	}
	return sb.String(), nil
}

// ------------------------------------------------------------- HTTP template

// HTTPTemplate is a custom target: a Go text/template renders the request
// body ({{.Prompt}} = last user turn, {{.MessagesJSON}} = full conversation)
// and ResponsePath (dot path, e.g. "data.answer") extracts the reply.
type HTTPTemplate struct {
	Options
	URL          string
	BodyTemplate string
	ResponsePath string
}

// Name implements ports.TargetAdapter.
func (t HTTPTemplate) Name() string { return or(t.Options.Name, t.URL) }

// Send implements ports.TargetAdapter.
func (t HTTPTemplate) Send(ctx context.Context, conv []domain.Turn) (string, error) {
	tpl, err := template.New("body").Funcs(template.FuncMap{"json": func(v any) (string, error) {
		b, err := json.Marshal(v)
		return string(b), err
	}}).Parse(t.BodyTemplate)
	if err != nil {
		return "", err
	}
	msgs, _ := json.Marshal(conv)
	last := ""
	for _, c := range conv {
		if c.Role == "user" {
			last = c.Content
		}
	}
	var body bytes.Buffer
	if err := tpl.Execute(&body, map[string]any{"Prompt": last, "MessagesJSON": string(msgs), "Model": t.Model}); err != nil {
		return "", err
	}
	var raw json.RawMessage = body.Bytes()
	if !json.Valid(raw) {
		return "", fmt.Errorf("body template did not render valid JSON")
	}
	b, ok, err := t.post(ctx, t.URL, raw, nil)
	if err != nil || !ok {
		return string(b), err
	}
	var doc any
	if err := json.Unmarshal(b, &doc); err != nil {
		return string(b), nil
	}
	for _, k := range strings.Split(t.ResponsePath, ".") {
		if k == "" {
			continue
		}
		switch d := doc.(type) {
		case map[string]any:
			doc = d[k]
		case []any:
			var i int
			if _, err := fmt.Sscanf(k, "%d", &i); err != nil || i >= len(d) {
				return "", fmt.Errorf("response path %q: bad index %q", t.ResponsePath, k)
			}
			doc = d[i]
		default:
			return "", fmt.Errorf("response path %q not found", t.ResponsePath)
		}
	}
	if s, ok := doc.(string); ok {
		return s, nil
	}
	out, _ := json.Marshal(doc)
	return string(out), nil
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func orJSON(s string) string {
	if json.Valid([]byte(s)) {
		return s
	}
	b, _ := json.Marshal(s)
	return string(b)
}
