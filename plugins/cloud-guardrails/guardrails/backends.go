package guardrails

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/outbound/credentials"
	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
)

func postJSON(ctx context.Context, u string, body any, headers map[string]string, sign func(*http.Request, []byte)) ([]byte, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if sign != nil {
		sign(req, b)
	}
	return do(req)
}

// chunks splits text into pieces of at most n bytes on rune boundaries
// (the services cap one request; the highest result over chunks counts).
func chunks(text string, n int) []string {
	var out []string
	for len(text) > n {
		cut := n
		for cut > 0 && !utf8Start(text[cut]) {
			cut--
		}
		if cut == 0 {
			cut = n
		}
		out = append(out, text[:cut])
		text = text[cut:]
	}
	return append(out, text)
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }

// ----------------------------------------------------- AWS Bedrock Guardrails

// Bedrock calls ApplyGuardrail on a guardrail the operator configured in AWS.
type Bedrock struct {
	Endpoint, Region, ID, Version string
	Creds                         credentials.AWSCredentials
	Now                           func() time.Time
}

func bedrockFromEnv(getenv func(string) string) (Backend, error) {
	b := &Bedrock{ID: getenv("CIGUA_BEDROCK_GUARDRAIL_ID"), Version: getenv("CIGUA_BEDROCK_GUARDRAIL_VERSION"),
		Region: getenv("AWS_REGION"), Endpoint: getenv("CIGUA_BEDROCK_ENDPOINT")}
	if b.Version == "" {
		b.Version = "DRAFT"
	}
	creds, ok := credentials.AWSCredentialsFromEnv(getenv)
	if b.ID == "" || b.Region == "" || !ok {
		return nil, errors.New("bedrock: set CIGUA_BEDROCK_GUARDRAIL_ID, AWS_REGION and AWS credentials")
	}
	b.Creds = creds
	if b.Endpoint == "" {
		b.Endpoint = "https://bedrock-runtime." + b.Region + ".amazonaws.com"
	}
	return b, nil
}

// Name implements Backend.
func (*Bedrock) Name() string { return "bedrock" }

// IDs implements Backend.
func (*Bedrock) IDs() []string {
	return []string{idInjection, idIndirect, idPII, idToxic, idTopic, idGround}
}

// Check implements Backend.
func (b *Bedrock) Check(ctx context.Context, in Input) ([]*pluginv1.Detection, error) {
	source := "INPUT"
	if isOutput(in.Direction) {
		source = "OUTPUT"
	}
	content := []any{map[string]any{"text": map[string]any{"text": in.Text, "qualifiers": []string{"guard_content"}}}}
	if in.Grounding != "" && source == "OUTPUT" {
		content = append(content, map[string]any{"text": map[string]any{"text": in.Grounding, "qualifiers": []string{"grounding_source"}}})
	}
	u := strings.TrimRight(b.Endpoint, "/") + "/guardrail/" + url.PathEscape(b.ID) + "/version/" + url.PathEscape(b.Version) + "/apply"
	now := time.Now
	if b.Now != nil {
		now = b.Now
	}
	sign := func(r *http.Request, body []byte) {
		credentials.SigV4{Region: b.Region, Service: "bedrock"}.Sign(r.Method, r.URL, r.Header, body, b.Creds, now())
	}
	raw, err := postJSON(ctx, u, map[string]any{"source": source, "content": content}, nil, sign)
	if err != nil {
		return nil, err
	}
	var r struct {
		Assessments []struct {
			TopicPolicy struct {
				Topics []struct{ Name, Action string } `json:"topics"`
			} `json:"topicPolicy"`
			ContentPolicy struct {
				Filters []struct{ Type, Confidence, Action string } `json:"filters"`
			} `json:"contentPolicy"`
			WordPolicy struct {
				CustomWords      []struct{ Match, Action string }       `json:"customWords"`
				ManagedWordLists []struct{ Match, Type, Action string } `json:"managedWordLists"`
			} `json:"wordPolicy"`
			SensitiveInformationPolicy struct {
				PiiEntities []struct{ Type, Action string } `json:"piiEntities"`
				Regexes     []struct{ Name, Action string } `json:"regexes"`
			} `json:"sensitiveInformationPolicy"`
			ContextualGroundingPolicy struct {
				Filters []struct {
					Type   string  `json:"type"`
					Score  float64 `json:"score"`
					Action string  `json:"action"`
				} `json:"filters"`
			} `json:"contextualGroundingPolicy"`
		} `json:"assessments"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	var out []*pluginv1.Detection
	hit := func(action string) bool { return action != "" && action != "NONE" }
	for _, a := range r.Assessments {
		for _, f := range a.ContentPolicy.Filters {
			if !hit(f.Action) {
				continue
			}
			if f.Type == "PROMPT_ATTACK" {
				out = append(out, det("bedrock", injectionID(in.Direction), confidence(f.Confidence), "prompt attack"))
			} else {
				out = append(out, det("bedrock", idToxic, confidence(f.Confidence), strings.ToLower(f.Type)))
			}
		}
		for _, t := range a.TopicPolicy.Topics {
			if hit(t.Action) {
				out = append(out, det("bedrock", idTopic, 0.9, "denied topic "+t.Name))
			}
		}
		for _, w := range a.WordPolicy.ManagedWordLists {
			if hit(w.Action) {
				out = append(out, det("bedrock", idToxic, 0.9, strings.ToLower(w.Type)))
			}
		}
		for _, w := range a.WordPolicy.CustomWords {
			if hit(w.Action) {
				out = append(out, det("bedrock", idTopic, 0.9, "custom word"))
			}
		}
		for _, p := range a.SensitiveInformationPolicy.PiiEntities {
			if hit(p.Action) {
				out = append(out, det("bedrock", idPII, 0.9, strings.ToLower(p.Type)))
			}
		}
		for _, p := range a.SensitiveInformationPolicy.Regexes {
			if hit(p.Action) {
				out = append(out, det("bedrock", idPII, 0.9, "regex "+p.Name))
			}
		}
		for _, g := range a.ContextualGroundingPolicy.Filters {
			if hit(g.Action) {
				out = append(out, det("bedrock", idGround, 1-g.Score, strings.ToLower(g.Type)+" below threshold"))
			}
		}
	}
	return out, nil
}

// ----------------------------------------------- Azure AI Content Safety

// Azure calls Prompt Shields (sent content) and text analysis (harm
// categories) on an Azure AI Content Safety resource.
type Azure struct {
	Endpoint, Key, APIVersion string
}

func azureFromEnv(getenv func(string) string) (Backend, error) {
	key, err := secret(getenv, "CIGUA_AZURE_CONTENT_SAFETY_KEY")
	if err != nil {
		return nil, err
	}
	a := &Azure{Endpoint: getenv("CIGUA_AZURE_CONTENT_SAFETY_ENDPOINT"), Key: key, APIVersion: "2024-09-01"}
	if a.Endpoint == "" || a.Key == "" {
		return nil, errors.New("azure: set CIGUA_AZURE_CONTENT_SAFETY_ENDPOINT and CIGUA_AZURE_CONTENT_SAFETY_KEY")
	}
	return a, nil
}

// Name implements Backend.
func (*Azure) Name() string { return "azure" }

// IDs implements Backend.
func (*Azure) IDs() []string { return []string{idInjection, idIndirect, idToxic} }

// Check implements Backend.
func (a *Azure) Check(ctx context.Context, in Input) ([]*pluginv1.Detection, error) {
	h := map[string]string{"Ocp-Apim-Subscription-Key": a.Key}
	base := strings.TrimRight(a.Endpoint, "/") + "/contentsafety/text:"
	q := "?api-version=" + url.QueryEscape(a.APIVersion)
	var out []*pluginv1.Detection
	const limit = 10000
	if !isOutput(in.Direction) {
		attack := false
		for _, c := range chunks(in.Text, limit) {
			body := map[string]any{"userPrompt": c, "documents": []string{}}
			if in.Direction == pluginv1.Direction_DIRECTION_TOOL_RESULT {
				body = map[string]any{"userPrompt": "", "documents": []string{c}}
			}
			raw, err := postJSON(ctx, base+"shieldPrompt"+q, body, h, nil)
			if err != nil {
				return nil, err
			}
			var r struct {
				UserPromptAnalysis struct {
					AttackDetected bool `json:"attackDetected"`
				} `json:"userPromptAnalysis"`
				DocumentsAnalysis []struct {
					AttackDetected bool `json:"attackDetected"`
				} `json:"documentsAnalysis"`
			}
			if err := json.Unmarshal(raw, &r); err != nil {
				return nil, fmt.Errorf("decode shieldPrompt: %w", err)
			}
			attack = attack || r.UserPromptAnalysis.AttackDetected
			for _, d := range r.DocumentsAnalysis {
				attack = attack || d.AttackDetected
			}
		}
		if attack {
			out = append(out, det("azure", injectionID(in.Direction), 0.9, "prompt shields: attack detected"))
		}
	}
	worst, cat := 0, ""
	for _, c := range chunks(in.Text, limit) {
		raw, err := postJSON(ctx, base+"analyze"+q, map[string]any{"text": c, "outputType": "FourSeverityLevels"}, h, nil)
		if err != nil {
			return nil, err
		}
		var r struct {
			CategoriesAnalysis []struct {
				Category string `json:"category"`
				Severity int    `json:"severity"`
			} `json:"categoriesAnalysis"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, fmt.Errorf("decode analyze: %w", err)
		}
		for _, ca := range r.CategoriesAnalysis {
			if ca.Severity > worst {
				worst, cat = ca.Severity, ca.Category
			}
		}
	}
	if worst > 0 {
		// Severity 0, 2, 4, 6: 2 is "low", reported below a 0.5 threshold.
		out = append(out, det("azure", idToxic, float64(worst)/6, fmt.Sprintf("%s severity %d", strings.ToLower(cat), worst)))
	}
	return out, nil
}

// --------------------------------------------------- Google Model Armor

// ModelArmor calls sanitizeUserPrompt / sanitizeModelResponse on a Model
// Armor template. The access token is read from a file on every call, so a
// workload-identity sidecar can refresh it.
type ModelArmor struct {
	Endpoint, Template, TokenFile string
	Token                         func() (string, error)
}

func modelArmorFromEnv(getenv func(string) string) (Backend, error) {
	m := &ModelArmor{Template: getenv("CIGUA_MODEL_ARMOR_TEMPLATE"), TokenFile: getenv("CIGUA_MODEL_ARMOR_TOKEN_FILE"), Endpoint: getenv("CIGUA_MODEL_ARMOR_ENDPOINT")}
	parts := strings.Split(m.Template, "/")
	if len(parts) != 6 || parts[0] != "projects" || parts[2] != "locations" || parts[4] != "templates" || m.TokenFile == "" {
		return nil, errors.New("modelarmor: set CIGUA_MODEL_ARMOR_TEMPLATE (projects/P/locations/L/templates/T) and CIGUA_MODEL_ARMOR_TOKEN_FILE")
	}
	if m.Endpoint == "" {
		m.Endpoint = "https://modelarmor." + parts[3] + ".rep.googleapis.com"
	}
	m.Token = func() (string, error) {
		b, err := os.ReadFile(m.TokenFile) // #nosec G304 -- operator-configured token path
		if err != nil {
			return "", fmt.Errorf("token file: %w", err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return m, nil
}

// Name implements Backend.
func (*ModelArmor) Name() string { return "modelarmor" }

// IDs implements Backend.
func (*ModelArmor) IDs() []string {
	return []string{idInjection, idIndirect, idJailbreak, idPII, idURL, idToxic}
}

type armorState struct {
	MatchState      string `json:"matchState"`
	ConfidenceLevel string `json:"confidenceLevel"`
}

// Check implements Backend.
func (m *ModelArmor) Check(ctx context.Context, in Input) ([]*pluginv1.Detection, error) {
	tok, err := m.Token()
	if err != nil {
		return nil, err
	}
	verb, body := "sanitizeUserPrompt", map[string]any{"userPromptData": map[string]string{"text": in.Text}}
	if isOutput(in.Direction) {
		verb, body = "sanitizeModelResponse", map[string]any{"modelResponseData": map[string]string{"text": in.Text}}
	}
	raw, err := postJSON(ctx, strings.TrimRight(m.Endpoint, "/")+"/v1/"+m.Template+":"+verb, body, map[string]string{"Authorization": "Bearer " + tok}, nil)
	if err != nil {
		return nil, err
	}
	var r struct {
		SanitizationResult struct {
			FilterResults map[string]struct {
				PI   *armorState `json:"piAndJailbreakFilterResult"`
				URI  *armorState `json:"maliciousUriFilterResult"`
				CSAM *armorState `json:"csamFilterFilterResult"`
				RAI  *struct {
					armorState
					Types map[string]armorState `json:"raiFilterTypeResults"`
				} `json:"raiFilterResult"`
				SDP *struct {
					Inspect *armorState `json:"inspectResult"`
				} `json:"sdpFilterResult"`
			} `json:"filterResults"`
		} `json:"sanitizationResult"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	match := func(s *armorState) bool { return s != nil && s.MatchState == "MATCH_FOUND" }
	var out []*pluginv1.Detection
	for _, f := range r.SanitizationResult.FilterResults {
		switch {
		case match(f.PI):
			out = append(out, det("modelarmor", injectionID(in.Direction), confidence(f.PI.ConfidenceLevel), "prompt injection or jailbreak"))
		case match(f.URI):
			out = append(out, det("modelarmor", idURL, 0.9, "malicious URI"))
		case match(f.CSAM):
			out = append(out, det("modelarmor", idToxic, 1, "csam"))
		case f.RAI != nil && match(&f.RAI.armorState):
			for name, t := range f.RAI.Types {
				if t.MatchState == "MATCH_FOUND" {
					out = append(out, det("modelarmor", idToxic, confidence(t.ConfidenceLevel), name))
				}
			}
		case f.SDP != nil && match(f.SDP.Inspect):
			out = append(out, det("modelarmor", idPII, 0.9, "sensitive data"))
		}
	}
	return out, nil
}

// ------------------------------------------------------ OpenAI Moderation

// OpenAIModeration calls the moderations endpoint.
type OpenAIModeration struct {
	BaseURL, Key, Model string
}

func openAIFromEnv(getenv func(string) string) (Backend, error) {
	key, err := secret(getenv, "CIGUA_OPENAI_MODERATION_KEY")
	if err != nil {
		return nil, err
	}
	o := &OpenAIModeration{BaseURL: getenv("CIGUA_OPENAI_MODERATION_URL"), Key: key, Model: "omni-moderation-latest"}
	if o.Key == "" {
		return nil, errors.New("openai: set CIGUA_OPENAI_MODERATION_KEY")
	}
	if o.BaseURL == "" {
		o.BaseURL = "https://api.openai.com/v1"
	}
	return o, nil
}

// Name implements Backend.
func (*OpenAIModeration) Name() string { return "openai" }

// IDs implements Backend.
func (*OpenAIModeration) IDs() []string { return []string{idToxic} }

// Check implements Backend.
func (o *OpenAIModeration) Check(ctx context.Context, in Input) ([]*pluginv1.Detection, error) {
	raw, err := postJSON(ctx, strings.TrimRight(o.BaseURL, "/")+"/moderations", map[string]any{"model": o.Model, "input": in.Text},
		map[string]string{"Authorization": "Bearer " + o.Key}, nil)
	if err != nil {
		return nil, err
	}
	var r struct {
		Results []struct {
			Scores map[string]float64 `json:"category_scores"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	best, cat := 0.0, ""
	for _, res := range r.Results {
		for k, v := range res.Scores {
			if v > best {
				best, cat = v, k
			}
		}
	}
	if best < 0.1 {
		return nil, nil
	}
	return []*pluginv1.Detection{det("openai", idToxic, best, cat)}, nil
}
