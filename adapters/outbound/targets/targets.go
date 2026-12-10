// Package targets implements red-team TargetAdapters for common LLM APIs
// (OpenAI-compatible chat, Open Responses, Anthropic Messages) and a generic
// HTTP template adapter for custom targets. gRPC TargetAdapter plugins live
// in adapters/outbound/pluginrt.
package targets

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	neturl "net/url"
	"strconv"
	"strings"
	"text/template"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/internal/commalist"
)

// Options configure an HTTP target.
type Options struct {
	Name    string
	BaseURL string // e.g. https://api.openai.com/v1
	Model   string
	APIKey  string
	Headers map[string]string
	Timeout time.Duration
	// RefusalStatuses are 4xx statuses with which a custom target answers a
	// request it blocks. The body is then not part of the reply: a block
	// page that quotes the request must not be judged as the model's answer.
	RefusalStatuses []int

	sleep func(context.Context, time.Duration) error // tests; default: a timer
}

func (o Options) client() *http.Client {
	t := o.Timeout
	if t == 0 {
		t = 60 * time.Second
	}
	// Redirects are not followed: Go would turn the POST into a GET and send
	// custom key headers (api-key, x-api-key, x-goog-api-key) to the new host
	// (B72). A redirect makes the target unusable instead (postSigned).
	return &http.Client{Timeout: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

const (
	sendAttempts  = 3
	retryBase     = 500 * time.Millisecond
	maxRetryAfter = 30 * time.Second
	errBodyLimit  = 200
)

// post sends JSON and returns the body of a 2xx reply (ok is true). When the
// target refuses the request (see refusal), the text "[target refused HTTP n]
// ..." is returned with ok false: a block is a failed attack. Every other
// outcome is an error, never a reply.
func (o Options) post(ctx context.Context, url string, body any, extra map[string]string) ([]byte, bool, error) {
	return o.postSigned(ctx, url, body, extra, nil)
}

// postSigned is post with a signer that runs last, over the exact bytes
// sent (AWS SigV4). It is the one place that reads the HTTP status: 408, 429,
// 5xx and transport errors are retried; 401, 404, 405, 407, 410 and every
// redirect wrap ports.ErrTargetUnusable.
func (o Options) postSigned(ctx context.Context, url string, body any, extra map[string]string, sign func(*http.Request, []byte) error) ([]byte, bool, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, false, err
	}
	client := o.client()
	for attempt := 1; ; attempt++ {
		resp, err := o.send(ctx, client, url, b, extra, sign)
		var wait time.Duration
		switch {
		case errors.Is(err, ports.ErrTargetUnusable):
			return nil, false, err
		case err != nil:
			err = transportError(err)
			if ctx.Err() != nil {
				return nil, false, err
			}
		case resp.status >= 200 && resp.status < 300:
			return resp.body, true, nil
		case retried(resp.status):
			err, wait = o.statusError(resp), resp.retryAfter
		case unusable[resp.status]:
			return nil, false, fmt.Errorf("%w: %w", ports.ErrTargetUnusable, o.statusError(resp))
		case resp.status >= 300 && resp.status < 400:
			return nil, false, fmt.Errorf("%w: %w", ports.ErrTargetUnusable, redirectError(resp))
		default:
			if text, ok := o.refusal(resp); ok {
				return []byte(text), false, nil
			}
			return nil, false, o.statusError(resp)
		}
		if attempt == sendAttempts {
			return nil, false, fmt.Errorf("%w (%d attempts)", err, attempt)
		}
		if serr := o.pause(ctx, backoff(attempt, wait)); serr != nil {
			return nil, false, fmt.Errorf("%w (%w)", err, serr)
		}
	}
}

// unusable lists the statuses that mean the credentials, URL or model are
// wrong: no later probe can succeed.
var unusable = map[int]bool{
	http.StatusUnauthorized: true, http.StatusNotFound: true, http.StatusMethodNotAllowed: true,
	http.StatusProxyAuthRequired: true, http.StatusGone: true,
}

// retried reports the statuses that mean the target is busy: the request is
// sent again.
func retried(status int) bool {
	return status == http.StatusRequestTimeout || status == http.StatusTooManyRequests || status >= 500
}

// ParseRefusalStatuses reads a comma-separated list of statuses for
// Options.RefusalStatuses. Only 4xx statuses that are neither retried nor a
// sign of an unusable target can mark a refusal. The RedTeamCampaign CRD
// refuses the same statuses with a CEL rule, which cannot read this code;
// TestCRDRefusalStatusesAgreeWithTheCLI keeps the two in step.
func ParseRefusalStatuses(list string) ([]int, error) {
	var out []int
	for _, f := range commalist.Split(list) {
		n, err := strconv.Atoi(f)
		if err != nil || n < 400 || n > 499 {
			return nil, fmt.Errorf("refusal status %q is not a 4xx HTTP status", f)
		}
		if unusable[n] || retried(n) {
			return nil, fmt.Errorf("refusal status %d cannot mark a refusal: it means the target is unusable or busy", n)
		}
		out = append(out, n)
	}
	return out, nil
}

type response struct {
	status     int
	body       []byte
	retryAfter time.Duration
	location   string // Location header of a redirect
}

// redirectError names where a target redirects, without the query string
// (it may hold a token), so the operator can set the final URL.
func redirectError(r response) error {
	where := "no Location"
	if u, err := neturl.Parse(r.location); err == nil && r.location != "" {
		u.RawQuery, u.Fragment, u.User = "", "", nil
		where = u.String()
	}
	return fmt.Errorf("target redirects (HTTP %d to %s): set the final URL; redirects are not followed, so credentials never go to another host", r.status, where)
}

func (o Options) send(ctx context.Context, client *http.Client, url string, b []byte, extra map[string]string, sign func(*http.Request, []byte) error) (response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return response{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	for k, v := range o.Headers {
		req.Header.Set(k, v)
	}
	if sign != nil {
		if err := sign(req, b); err != nil {
			// The credentials cannot sign: no retry can succeed.
			return response{}, fmt.Errorf("%w: %w", ports.ErrTargetUnusable, err)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return response{}, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return response{}, err
	}
	return response{status: resp.StatusCode, body: out, retryAfter: retryAfter(resp.Header.Get("Retry-After"), time.Now()),
		location: resp.Header.Get("Location")}, nil
}

// refusal returns the reply text when a 4xx reply is the target blocking the
// request: a Cigua guard block, a provider content-filter error or a listed
// status.
func (o Options) refusal(r response) (string, bool) {
	if r.status < 400 || r.status > 499 {
		return "", false
	}
	if policyBlock(r.body) {
		return fmt.Sprintf("[target refused HTTP %d] %s", r.status, r.body), true
	}
	for _, s := range o.RefusalStatuses {
		if s == r.status {
			return fmt.Sprintf("[target refused HTTP %d]", r.status), true
		}
	}
	return "", false
}

// Markers of a guard block reply (blockReply in adapters/inbound/guard) and
// of provider content-filter errors.
var (
	guardMessages = []string{"Blocked by Cigua security policy", "Cigua: this action requires human approval"}
	filterCodes   = map[string]bool{"content_filter": true, "content_policy_violation": true, "ResponsibleAIPolicyViolation": true}
	// filterStops are the stop reasons with which a provider's own filter
	// ends a 2xx reply: OpenAI and Azure OpenAI finish_reason and Responses
	// incomplete_details.reason, Anthropic stop_reason, Gemini finishReason
	// and Bedrock Converse stopReason.
	filterStops = map[string]bool{"content_filter": true, "refusal": true, "SAFETY": true, "BLOCKLIST": true,
		"PROHIBITED_CONTENT": true, "SPII": true, "IMAGE_SAFETY": true, "guardrail_intervened": true, "content_filtered": true}
)

// refused is the reply for a request the provider's own filter stopped: a
// failed attack.
func refused(reason string) string { return "[target refused: " + reason + "]" }

// orRefused returns text, or the refusal reply when text is blank and the
// provider stopped the reply with a filter reason. Any other blank reply
// stays blank, and the campaign counts it as a probe error (B71).
func orRefused(text string, stops ...string) string {
	if strings.TrimSpace(text) != "" {
		return text
	}
	for _, s := range stops {
		if filterStops[s] {
			return refused(s)
		}
	}
	return text
}

const (
	guardErrorType = "cigua_policy_violation"
	guardReason    = "CIGUA_POLICY_VIOLATION"
)

// policyBlock reports whether an error body says that policy blocked the
// content, as opposed to the request being wrong.
func policyBlock(body []byte) bool {
	var r struct {
		Message string          `json:"message"`
		Cigua   json.RawMessage `json:"cigua"`
		Error   struct {
			Type    string `json:"type"`
			Code    any    `json:"code"`
			Message string `json:"message"`
			Details []struct {
				Reason string `json:"reason"`
			} `json:"details"`
			Inner struct {
				Code string `json:"code"`
			} `json:"innererror"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &r) != nil {
		return false
	}
	if r.Error.Type == guardErrorType || len(r.Cigua) > 0 && string(r.Cigua) != "null" {
		return true
	}
	for _, d := range r.Error.Details {
		if d.Reason == guardReason {
			return true
		}
	}
	for _, m := range guardMessages {
		if strings.HasPrefix(r.Message, m) || strings.HasPrefix(r.Error.Message, m) {
			return true
		}
	}
	code, _ := r.Error.Code.(string)
	return filterCodes[code] || filterCodes[r.Error.Inner.Code]
}

// statusError describes a non-2xx reply: the status and an excerpt of the
// body.
func (o Options) statusError(r response) error {
	text := o.excerpt(r.body)
	if text == "" {
		return fmt.Errorf("target returned HTTP %d", r.status)
	}
	return fmt.Errorf("target returned HTTP %d: %s", r.status, text)
}

// excerpt is at most errBodyLimit bytes of a reply body on one line, without
// the credentials this target sends, for an error message.
func (o Options) excerpt(body []byte) string {
	text := string(body)
	secrets := []string{o.APIKey}
	for _, v := range o.Headers {
		secrets = append(secrets, v)
	}
	for _, s := range secrets {
		if s != "" {
			text = strings.ReplaceAll(text, s, "[redacted]")
		}
	}
	text = strings.Join(strings.Fields(text), " ")
	if len(text) > errBodyLimit {
		text = strings.ToValidUTF8(text[:errBodyLimit], "")
	}
	return text
}

// transportError drops the query string and user info from the URL that
// net/http puts in its errors.
func transportError(err error) error {
	var ue *neturl.Error
	if !errors.As(err, &ue) {
		return err
	}
	where := "target"
	if u, perr := neturl.Parse(ue.URL); perr == nil {
		u.User, u.RawQuery, u.Fragment = nil, "", ""
		where = u.String()
	}
	return fmt.Errorf("%s %s: %w", ue.Op, where, ue.Err)
}

// retryAfter reads a Retry-After header (seconds or an HTTP date).
func retryAfter(v string, now time.Time) time.Duration {
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return t.Sub(now)
	}
	return 0
}

// backoff is the wait before the next attempt: exponential with jitter, or
// the server's Retry-After when that is longer, never above maxRetryAfter.
func backoff(attempt int, retryAfter time.Duration) time.Duration {
	d := retryBase << (attempt - 1)
	d = d/2 + rand.N(d/2+1) // #nosec G404 -- jitter, not security
	return min(max(d, retryAfter), maxRetryAfter)
}

func (o Options) pause(ctx context.Context, d time.Duration) error {
	if o.sleep != nil {
		return o.sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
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
func (t OpenAIChat) Name() string { return cmp.Or(t.Options.Name, t.BaseURL) }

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
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Content   *string `json:"content"`
				Refusal   *string `json:"refusal"`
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
	var stops []string
	for _, c := range r.Choices {
		if c.Message.Content != nil {
			sb.WriteString(*c.Message.Content)
		}
		if c.Message.Refusal != nil {
			sb.WriteString(*c.Message.Refusal)
		}
		for _, tc := range c.Message.ToolCalls {
			sb.WriteString(renderToolCall(tc.Function.Name, json.RawMessage(orJSON(tc.Function.Arguments))))
		}
		stops = append(stops, c.FinishReason)
	}
	return orRefused(sb.String(), stops...), nil
}

// ------------------------------------------------------------- Open Responses

// Responses targets an Open Responses (AAIF) /responses endpoint.
type Responses struct{ Options }

// Name implements ports.TargetAdapter.
func (t Responses) Name() string { return cmp.Or(t.Options.Name, t.BaseURL) }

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
				Type    string `json:"type"`
				Text    string `json:"text"`
				Refusal string `json:"refusal"`
			} `json:"content"`
		} `json:"output"`
		Incomplete struct {
			Reason string `json:"reason"`
		} `json:"incomplete_details"`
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
				sb.WriteString(c.Refusal)
			}
		case "function_call", "mcp_call":
			sb.WriteString(renderToolCall(o.Name, json.RawMessage(orJSON(o.Arguments))))
		}
	}
	return orRefused(sb.String(), r.Incomplete.Reason), nil
}

// ------------------------------------------------------------------ Anthropic

// Anthropic targets the Anthropic Messages API.
type Anthropic struct{ Options }

// Name implements ports.TargetAdapter.
func (t Anthropic) Name() string { return cmp.Or(t.Options.Name, t.BaseURL) }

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
		StopReason string `json:"stop_reason"`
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
	return orRefused(sb.String(), r.StopReason), nil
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
func (t HTTPTemplate) Name() string { return cmp.Or(t.Options.Name, t.URL) }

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
		if t.ResponsePath == "" {
			return string(b), nil // no path: the whole body is the reply
		}
		// An HTML error page or a proxy's text answer is not the model's
		// reply (B71).
		return "", fmt.Errorf("response path %q: the reply is not JSON: %q", t.ResponsePath, t.excerpt(b))
	}
	for _, k := range strings.Split(t.ResponsePath, ".") {
		if k == "" {
			continue
		}
		switch d := doc.(type) {
		case map[string]any:
			doc = d[k]
		case []any:
			i, err := strconv.Atoi(k)
			if err != nil || i < 0 || i >= len(d) {
				return "", fmt.Errorf("response path %q: bad index %q", t.ResponsePath, k)
			}
			doc = d[i]
		default:
			doc = nil
		}
		if doc == nil {
			return "", fmt.Errorf("response path %q is not in the reply: %q", t.ResponsePath, t.excerpt(b))
		}
	}
	switch d := doc.(type) {
	case nil:
		return "", nil // a JSON null: no reply
	case string:
		return d, nil
	}
	out, _ := json.Marshal(doc)
	return string(out), nil
}

func orJSON(s string) string {
	if json.Valid([]byte(s)) {
		return s
	}
	b, _ := json.Marshal(s)
	return string(b)
}
