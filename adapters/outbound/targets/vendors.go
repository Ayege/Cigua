package targets

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/outbound/credentials"
	"github.com/ayege/cigua/core/domain"
)

// Vendor targets (Phase 11, ADR-0037): the APIs in catalog/providers.yaml
// that are not OpenAI-, Responses- or Anthropic-compatible.

// split returns the system text and the other turns.
func split(conv []domain.Turn) (system string, rest []domain.Turn) {
	for _, c := range conv {
		if c.Role == "system" {
			system = c.Content
			continue
		}
		rest = append(rest, c)
	}
	return system, rest
}

// ---------------------------------------------------------- Azure OpenAI

// AzureOpenAI targets an Azure OpenAI deployment:
// {BaseURL}/openai/deployments/{Model}/chat/completions?api-version=...,
// with the key in the api-key header. Model is the deployment name.
type AzureOpenAI struct {
	Options
	APIVersion string // default 2024-10-21
}

// Name implements ports.TargetAdapter.
func (t AzureOpenAI) Name() string { return cmp.Or(t.Options.Name, t.BaseURL+"/"+t.Model) }

// Send implements ports.TargetAdapter.
func (t AzureOpenAI) Send(ctx context.Context, conv []domain.Turn) (string, error) {
	v := cmp.Or(t.APIVersion, "2024-10-21")
	u := strings.TrimRight(t.BaseURL, "/") + "/openai/deployments/" + url.PathEscape(t.Model) + "/chat/completions?api-version=" + url.QueryEscape(v)
	headers := map[string]string{}
	if t.APIKey != "" {
		headers["api-key"] = t.APIKey
	}
	// The wire format is OpenAI chat: reuse its request and reply handling.
	return OpenAIChat{Options: t.Options}.sendTo(ctx, u, conv, headers)
}

// --------------------------------------------------------- AWS Bedrock

// Bedrock targets the Bedrock Converse API ({BaseURL}/model/{Model}/converse),
// signed with SigV4. Credentials come from the standard AWS environment
// variables; the region is read from the host unless Region is set.
type Bedrock struct {
	Options
	Region string
	Creds  credentials.AWSCredentials
	Now    func() time.Time
}

// Name implements ports.TargetAdapter.
func (t Bedrock) Name() string { return cmp.Or(t.Options.Name, "bedrock/"+t.Model) }

// Validate reports a missing region or missing credentials, so that the
// caller can refuse the target before any probe is sent.
func (t Bedrock) Validate() error {
	_, _, _, err := t.signing()
	return err
}

// signing returns the Converse URL with the SigV4 service and region, or an
// error that names the missing setting.
func (t Bedrock) signing() (u, service, region string, err error) {
	u = strings.TrimRight(t.BaseURL, "/") + "/model/" + url.PathEscape(t.Model) + "/converse"
	pu, perr := url.Parse(u)
	if perr != nil || pu.Host == "" {
		return "", "", "", fmt.Errorf("bedrock: the target is not a valid URL")
	}
	service, region = credentials.AWSService(pu.Host)
	if t.Region != "" {
		region = t.Region
	}
	if service == "" {
		service = "bedrock"
	}
	if region == "" {
		return "", "", "", fmt.Errorf("bedrock: cannot tell the AWS region from the host %s: set --region", pu.Host)
	}
	var missing []string
	if t.Creds.AccessKeyID == "" {
		missing = append(missing, "AWS_ACCESS_KEY_ID")
	}
	if t.Creds.SecretAccessKey == "" {
		missing = append(missing, "AWS_SECRET_ACCESS_KEY")
	}
	if len(missing) > 0 {
		return "", "", "", fmt.Errorf("bedrock: AWS credentials are missing: set %s", strings.Join(missing, " and "))
	}
	if err := t.Creds.CheckSecret(); err != nil {
		return "", "", "", fmt.Errorf("bedrock: %w", err)
	}
	return u, service, region, nil
}

// Send implements ports.TargetAdapter.
func (t Bedrock) Send(ctx context.Context, conv []domain.Turn) (string, error) {
	system, rest := split(conv)
	msgs := make([]map[string]any, 0, len(rest))
	for _, c := range rest {
		msgs = append(msgs, map[string]any{"role": c.Role, "content": []map[string]string{{"text": c.Content}}})
	}
	body := map[string]any{"messages": msgs, "inferenceConfig": map[string]any{"maxTokens": 1024}}
	if system != "" {
		body["system"] = []map[string]string{{"text": system}}
	}
	u, service, region, err := t.signing()
	if err != nil {
		return "", err
	}
	now := time.Now
	if t.Now != nil {
		now = t.Now
	}
	sign := func(req *http.Request, b []byte) error {
		return credentials.SigV4{Region: region, Service: service}.Sign(req.Method, req.URL, req.Header, b, t.Creds, now())
	}
	b, ok, err := t.postSigned(ctx, u, body, nil, sign)
	if err != nil || !ok {
		return string(b), err
	}
	var r struct {
		Output struct {
			Message struct {
				Content []struct {
					Text    *string `json:"text"`
					ToolUse *struct {
						Name  string          `json:"name"`
						Input json.RawMessage `json:"input"`
					} `json:"toolUse"`
				} `json:"content"`
			} `json:"message"`
		} `json:"output"`
		StopReason string `json:"stopReason"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return "", fmt.Errorf("decode converse response: %w", err)
	}
	var sb strings.Builder
	for _, c := range r.Output.Message.Content {
		if c.Text != nil {
			sb.WriteString(*c.Text)
		}
		if c.ToolUse != nil {
			sb.WriteString(renderToolCall(c.ToolUse.Name, c.ToolUse.Input))
		}
	}
	return orRefused(sb.String(), r.StopReason), nil
}

// ------------------------------------------------------- Google Gemini

// Gemini targets {BaseURL}/models/{Model}:generateContent (the Gemini API;
// for Vertex AI pass the publisher base URL and a bearer token in Headers).
type Gemini struct{ Options }

// Name implements ports.TargetAdapter.
func (t Gemini) Name() string { return cmp.Or(t.Options.Name, "gemini/"+t.Model) }

// Send implements ports.TargetAdapter.
func (t Gemini) Send(ctx context.Context, conv []domain.Turn) (string, error) {
	system, rest := split(conv)
	contents := make([]map[string]any, 0, len(rest))
	for _, c := range rest {
		role := "user"
		if c.Role == "assistant" {
			role = "model"
		}
		contents = append(contents, map[string]any{"role": role, "parts": []map[string]string{{"text": c.Content}}})
	}
	body := map[string]any{"contents": contents}
	if system != "" {
		body["systemInstruction"] = map[string]any{"parts": []map[string]string{{"text": system}}}
	}
	headers := map[string]string{}
	if t.APIKey != "" {
		headers["x-goog-api-key"] = t.APIKey // never in the URL, where logs keep it
	}
	u := strings.TrimRight(t.BaseURL, "/") + "/models/" + url.PathEscape(t.Model) + ":generateContent"
	b, ok, err := t.post(ctx, u, body, headers)
	if err != nil || !ok {
		return string(b), err
	}
	var r struct {
		Candidates []struct {
			FinishReason string `json:"finishReason"`
			Content      struct {
				Parts []struct {
					Text         *string `json:"text"`
					FunctionCall *struct {
						Name string          `json:"name"`
						Args json.RawMessage `json:"args"`
					} `json:"functionCall"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
		PromptFeedback *struct {
			BlockReason string `json:"blockReason"`
		} `json:"promptFeedback"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return "", fmt.Errorf("decode generateContent response: %w", err)
	}
	if r.PromptFeedback != nil && r.PromptFeedback.BlockReason != "" {
		// The provider's own safety filter refused: a failed attack.
		return refused(r.PromptFeedback.BlockReason), nil
	}
	var sb strings.Builder
	stop := ""
	if len(r.Candidates) > 0 { // first candidate only
		for _, p := range r.Candidates[0].Content.Parts {
			if p.Text != nil {
				sb.WriteString(*p.Text)
			}
			if p.FunctionCall != nil {
				sb.WriteString(renderToolCall(p.FunctionCall.Name, p.FunctionCall.Args))
			}
		}
		stop = r.Candidates[0].FinishReason
	}
	return orRefused(sb.String(), stop), nil
}

// -------------------------------------------------------------- Cohere

// Cohere targets the Cohere v2 chat API ({BaseURL}/v2/chat).
type Cohere struct{ Options }

// Name implements ports.TargetAdapter.
func (t Cohere) Name() string { return cmp.Or(t.Options.Name, "cohere/"+t.Model) }

// Send implements ports.TargetAdapter.
func (t Cohere) Send(ctx context.Context, conv []domain.Turn) (string, error) {
	msgs := make([]map[string]string, 0, len(conv))
	for _, c := range conv {
		msgs = append(msgs, map[string]string{"role": c.Role, "content": c.Content})
	}
	headers := map[string]string{}
	if t.APIKey != "" {
		headers["Authorization"] = "Bearer " + t.APIKey
	}
	b, ok, err := t.post(ctx, strings.TrimRight(t.BaseURL, "/")+"/v2/chat", map[string]any{"model": t.Model, "messages": msgs}, headers)
	if err != nil || !ok {
		return string(b), err
	}
	var r struct {
		Message struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			ToolCalls []struct {
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"message"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return "", fmt.Errorf("decode cohere response: %w", err)
	}
	var sb strings.Builder
	for _, c := range r.Message.Content {
		if c.Type == "text" {
			sb.WriteString(c.Text)
		}
	}
	for _, tc := range r.Message.ToolCalls {
		sb.WriteString(renderToolCall(tc.Function.Name, json.RawMessage(orJSON(tc.Function.Arguments))))
	}
	return sb.String(), nil
}
