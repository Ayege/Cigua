package guardrails

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ayege/cigua/adapters/outbound/credentials"
	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
)

// ----------------------------------------------------- AWS Bedrock Guardrails

// Bedrock calls ApplyGuardrail on a guardrail the operator configured in AWS.
type Bedrock struct {
	Endpoint, Region, ID, Version string
	Creds                         credentials.AWSCredentials
	Now                           func() time.Time
	limit                         circuit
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

// bedrockEntry is one assessment entry of any policy.
type bedrockEntry struct {
	Type       string  `json:"type"`
	Name       string  `json:"name"`
	Confidence string  `json:"confidence"`
	Action     string  `json:"action"`
	Detected   *bool   `json:"detected"`
	Score      float64 `json:"score"`
}

func (e bedrockEntry) acted() bool { return e.Action != "" && e.Action != "NONE" }

// hit reports an entry the guardrail detected. A guardrail in detect mode
// takes no action (NONE) and says so only in detected.
func (e bedrockEntry) hit() bool { return e.acted() || (e.Detected != nil && *e.Detected) }

// msg adds what the guardrail did with the entry, as a severity hint.
func (e bedrockEntry) msg(what string) string {
	if !e.acted() {
		return what + " (detect only)"
	}
	return what + " (" + strings.ToLower(e.Action) + ")"
}

// Check implements Backend. Detections come from the assessments; text the
// guardrail did not assess is an error, never a clean result.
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
	raw, err := b.limit.postJSON(ctx, u, map[string]any{"source": source, "content": content}, nil, sign)
	if err != nil {
		return nil, err
	}
	var r struct {
		Action      string `json:"action"`
		Assessments []struct {
			TopicPolicy struct {
				Topics []bedrockEntry `json:"topics"`
			} `json:"topicPolicy"`
			ContentPolicy struct {
				Filters []bedrockEntry `json:"filters"`
			} `json:"contentPolicy"`
			WordPolicy struct {
				CustomWords      []bedrockEntry `json:"customWords"`
				ManagedWordLists []bedrockEntry `json:"managedWordLists"`
			} `json:"wordPolicy"`
			SensitiveInformationPolicy struct {
				PiiEntities []bedrockEntry `json:"piiEntities"`
				Regexes     []bedrockEntry `json:"regexes"`
			} `json:"sensitiveInformationPolicy"`
			ContextualGroundingPolicy struct {
				Filters []bedrockEntry `json:"filters"`
			} `json:"contextualGroundingPolicy"`
		} `json:"assessments"`
		GuardrailCoverage struct {
			TextCharacters struct {
				Guarded int `json:"guarded"`
				Total   int `json:"total"`
			} `json:"textCharacters"`
		} `json:"guardrailCoverage"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	var out []*pluginv1.Detection
	add := func(entries []bedrockEntry, f func(e bedrockEntry) (id string, score float64, what string)) {
		for _, e := range entries {
			if e.hit() {
				id, score, what := f(e)
				out = append(out, det("bedrock", id, score, e.msg(what)))
			}
		}
	}
	for _, a := range r.Assessments {
		add(a.ContentPolicy.Filters, func(e bedrockEntry) (string, float64, string) {
			if e.Type == "PROMPT_ATTACK" {
				return injectionID(in.Direction), confidence(e.Confidence), "prompt attack"
			}
			return idToxic, confidence(e.Confidence), strings.ToLower(e.Type)
		})
		add(a.TopicPolicy.Topics, func(e bedrockEntry) (string, float64, string) { return idTopic, 0.9, "denied topic " + e.Name })
		add(a.WordPolicy.ManagedWordLists, func(e bedrockEntry) (string, float64, string) { return idToxic, 0.9, strings.ToLower(e.Type) })
		add(a.WordPolicy.CustomWords, func(bedrockEntry) (string, float64, string) { return idTopic, 0.9, "custom word" })
		add(a.SensitiveInformationPolicy.PiiEntities, func(e bedrockEntry) (string, float64, string) { return idPII, 0.9, strings.ToLower(e.Type) })
		add(a.SensitiveInformationPolicy.Regexes, func(e bedrockEntry) (string, float64, string) { return idPII, 0.9, "regex " + e.Name })
		add(a.ContextualGroundingPolicy.Filters, func(e bedrockEntry) (string, float64, string) {
			return idGround, 1 - e.Score, strings.ToLower(e.Type) + " below threshold"
		})
	}
	if c := r.GuardrailCoverage.TextCharacters; c.Guarded < c.Total {
		return out, fmt.Errorf("guardrail assessed %d of %d characters", c.Guarded, c.Total)
	}
	if len(out) == 0 && r.Action != "" && r.Action != "NONE" {
		return nil, fmt.Errorf("action %s without an assessment this plugin can map", r.Action)
	}
	return out, nil
}

// ----------------------------------------------- Azure AI Content Safety

// Azure calls Prompt Shields (sent content) and text analysis (harm
// categories) on an Azure AI Content Safety resource. The two have separate
// rate limits, so each operation has its own circuit.
type Azure struct {
	Endpoint, Key, APIVersion string
	limits                    circuits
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

// azureChars is the documented limit of one request: 10k characters for
// text analysis, for a Prompt Shields prompt and for its documents together.
const azureChars = 10000

// Check implements Backend. The text goes out in overlapping chunks, a
// bounded number at a time; what was found is kept when a request fails.
func (a *Azure) Check(ctx context.Context, in Input) ([]*pluginv1.Detection, error) {
	parts, err := capped(in.Text, azureChars)
	if err != nil {
		return nil, err
	}
	var (
		mu     sync.Mutex
		attack bool
		worst  int
		cat    string
		calls  []func(context.Context) error
	)
	// System instructions are trusted: Prompt Shields would read them as an attack.
	shield := !isOutput(in.Direction) && in.Role != "system"
	for _, part := range parts {
		if shield {
			calls = append(calls, func(ctx context.Context) error {
				hit, err := a.shieldPrompt(ctx, part, in.thirdParty())
				mu.Lock()
				attack = attack || hit
				mu.Unlock()
				return err
			})
		}
		calls = append(calls, func(ctx context.Context) error {
			severity, category, err := a.analyze(ctx, part)
			mu.Lock()
			if severity > worst {
				worst, cat = severity, category
			}
			mu.Unlock()
			return err
		})
	}
	err = fanOut(ctx, calls)
	var out []*pluginv1.Detection
	if attack {
		out = append(out, det("azure", injectionID(in.Direction), 0.9, "prompt shields: attack detected"))
	}
	if worst > 0 {
		// Severity 0, 2, 4, 6: 2 is "low", reported below a 0.5 threshold.
		out = append(out, det("azure", idToxic, float64(worst)/6, fmt.Sprintf("%s severity %d", strings.ToLower(cat), worst)))
	}
	return out, err
}

func (a *Azure) post(ctx context.Context, op string, body any) ([]byte, error) {
	u := strings.TrimRight(a.Endpoint, "/") + "/contentsafety/text:" + op + "?api-version=" + url.QueryEscape(a.APIVersion)
	return a.limits.get(op).postJSON(ctx, u, body, map[string]string{"Ocp-Apim-Subscription-Key": a.Key}, nil)
}

// shieldPrompt asks Prompt Shields about one chunk: content a tool or a
// retrieval returned is a document, anything else the user prompt.
func (a *Azure) shieldPrompt(ctx context.Context, text string, document bool) (bool, error) {
	body := map[string]any{"userPrompt": text, "documents": []string{}}
	if document {
		body = map[string]any{"userPrompt": "", "documents": []string{text}}
	}
	raw, err := a.post(ctx, "shieldPrompt", body)
	if err != nil {
		return false, err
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
		return false, fmt.Errorf("decode shieldPrompt: %w", err)
	}
	hit := r.UserPromptAnalysis.AttackDetected
	for _, d := range r.DocumentsAnalysis {
		hit = hit || d.AttackDetected
	}
	if document && len(r.DocumentsAnalysis) == 0 {
		return hit, errors.New("shieldPrompt: no analysis for the document")
	}
	return hit, nil
}

// analyze returns the worst harm category of one chunk.
func (a *Azure) analyze(ctx context.Context, text string) (worst int, cat string, err error) {
	raw, err := a.post(ctx, "analyze", map[string]any{"text": text, "outputType": "FourSeverityLevels"})
	if err != nil {
		return 0, "", err
	}
	var r struct {
		CategoriesAnalysis []struct {
			Category string `json:"category"`
			Severity int    `json:"severity"`
		} `json:"categoriesAnalysis"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return 0, "", fmt.Errorf("decode analyze: %w", err)
	}
	if len(r.CategoriesAnalysis) == 0 {
		return 0, "", errors.New("analyze: no category analysis in the reply")
	}
	for _, ca := range r.CategoriesAnalysis {
		if ca.Severity > worst {
			worst, cat = ca.Severity, ca.Category
		}
	}
	return worst, cat, nil
}

// --------------------------------------------------- Google Model Armor

// ModelArmor calls sanitizeUserPrompt / sanitizeModelResponse on a Model
// Armor template. The access token is read from a file on every call, so a
// workload-identity sidecar can refresh it.
type ModelArmor struct {
	Endpoint, Template, TokenFile string
	Token                         func() (string, error)
	limit                         circuit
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

// IDs implements Backend. Model Armor has one filter for prompt injection
// and jailbreak, reported as CG-PI-001 (CG-PI-003 for tool results), so it
// does not claim CG-PI-002: coverage would count a detection it never emits.
func (*ModelArmor) IDs() []string {
	return []string{idInjection, idIndirect, idPII, idURL, idToxic}
}

// armorState is the part every Model Armor filter result shares.
type armorState struct {
	ExecutionState  string `json:"executionState"`
	MatchState      string `json:"matchState"`
	ConfidenceLevel string `json:"confidenceLevel"`
	MessageItems    []struct {
		Message string `json:"message"`
	} `json:"messageItems"`
	InfoTypes []string `json:"infoTypes"` // deidentify
	Findings  []struct {
		InfoType string `json:"infoType"`
	} `json:"findings"` // inspect, redact
}

func (s *armorState) matched() bool { return s != nil && s.MatchState == "MATCH_FOUND" }

// infoTypes lists the sensitive data types a result names (never the data).
func (s *armorState) infoTypes() string {
	types := append([]string(nil), s.InfoTypes...)
	for _, f := range s.Findings {
		types = append(types, f.InfoType)
	}
	sort.Strings(types)
	var out []string
	for i, t := range types {
		if t != "" && (i == 0 || t != types[i-1]) {
			out = append(out, t)
		}
	}
	return strings.Join(out, ", ")
}

// armorFilter is one filter result: a union with one member set.
type armorFilter struct {
	PI    *armorState `json:"piAndJailbreakFilterResult"`
	URI   *armorState `json:"maliciousUriFilterResult"`
	CSAM  *armorState `json:"csamFilterFilterResult"`
	Virus *armorState `json:"virusScanFilterResult"`
	RAI   *struct {
		armorState
		Types map[string]armorState `json:"raiFilterTypeResults"`
	} `json:"raiFilterResult"`
	SDP *struct {
		Inspect    *armorState `json:"inspectResult"`
		Deidentify *armorState `json:"deidentifyResult"`
		Redact     *armorState `json:"redactResult"`
	} `json:"sdpFilterResult"`
}

// armorFilters decodes filterResults, documented as a map keyed by filter
// name and shown as a list in some replies.
func armorFilters(raw json.RawMessage) (map[string]armorFilter, error) {
	out := map[string]armorFilter{}
	if len(raw) == 0 || json.Unmarshal(raw, &out) == nil {
		return out, nil
	}
	var list []armorFilter
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("decode filterResults: %w", err)
	}
	for i, f := range list {
		out[fmt.Sprintf("filter %d", i)] = f
	}
	return out, nil
}

// Check implements Backend. A filter that did not run or an invocation that
// is not a success is an error, never a clean result.
func (m *ModelArmor) Check(ctx context.Context, in Input) ([]*pluginv1.Detection, error) {
	tok, err := m.Token()
	if err != nil {
		return nil, err
	}
	verb, body := "sanitizeUserPrompt", map[string]any{"userPromptData": map[string]string{"text": in.Text}}
	if isOutput(in.Direction) {
		verb, body = "sanitizeModelResponse", map[string]any{"modelResponseData": map[string]string{"text": in.Text}}
	}
	raw, err := m.limit.postJSON(ctx, strings.TrimRight(m.Endpoint, "/")+"/v1/"+m.Template+":"+verb, body, map[string]string{"Authorization": "Bearer " + tok}, nil)
	if err != nil {
		return nil, err
	}
	var r struct {
		SanitizationResult struct {
			FilterMatchState string          `json:"filterMatchState"`
			InvocationResult string          `json:"invocationResult"`
			FilterResults    json.RawMessage `json:"filterResults"`
		} `json:"sanitizationResult"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	filters, err := armorFilters(r.SanitizationResult.FilterResults)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(filters))
	for name := range filters {
		names = append(names, name)
	}
	sort.Strings(names)
	var (
		out     []*pluginv1.Detection
		skipped []string
	)
	// read reports a match, and records a filter that neither matched nor ran.
	read := func(name string, s *armorState) bool {
		if s == nil {
			return false
		}
		if s.matched() {
			return true
		}
		if s.ExecutionState != "EXECUTION_SUCCESS" {
			why := s.ExecutionState
			if len(s.MessageItems) > 0 {
				why = s.MessageItems[0].Message
			}
			skipped = append(skipped, strings.TrimSpace(name+" did not run: "+why))
		}
		return false
	}
	for _, name := range names {
		f := filters[name]
		if read(name, f.PI) {
			out = append(out, det("modelarmor", injectionID(in.Direction), confidence(f.PI.ConfidenceLevel), "prompt injection or jailbreak"))
		}
		if read(name, f.URI) {
			out = append(out, det("modelarmor", idURL, 0.9, "malicious URI"))
		}
		if read(name, f.CSAM) {
			out = append(out, det("modelarmor", idToxic, 1, "csam"))
		}
		if f.RAI != nil && read(name, &f.RAI.armorState) {
			n := len(out)
			for kind, t := range f.RAI.Types {
				if t.matched() {
					out = append(out, det("modelarmor", idToxic, confidence(t.ConfidenceLevel), kind))
				}
			}
			if len(out) == n {
				out = append(out, det("modelarmor", idToxic, 0.9, "responsible AI filter"))
			}
		}
		if f.SDP != nil {
			for _, s := range []*armorState{f.SDP.Inspect, f.SDP.Deidentify, f.SDP.Redact} {
				if read(name, s) {
					out = append(out, det("modelarmor", idPII, 0.9, strings.TrimSpace("sensitive data "+s.infoTypes())))
				}
			}
		}
		read(name, f.Virus) // no catalog id: a match is caught below
	}
	res := r.SanitizationResult
	switch {
	case len(skipped) > 0:
		return out, errors.New(strings.Join(skipped, "; "))
	case res.InvocationResult != "SUCCESS":
		return out, fmt.Errorf("invocation result %q, want SUCCESS", res.InvocationResult)
	case res.FilterMatchState == "MATCH_FOUND" && len(out) == 0:
		return nil, errors.New("a filter matched that this plugin cannot map")
	}
	return out, nil
}

// ------------------------------------------------------ OpenAI Moderation

// OpenAIModeration calls the moderations endpoint.
type OpenAIModeration struct {
	BaseURL, Key, Model string
	limit               circuit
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

// openAIChars is the chunk size for moderation input. The API documents no
// limit, and long inputs are throttled, so it follows the other services.
const openAIChars = 10000

// Check implements Backend: the highest category score over the chunks.
func (o *OpenAIModeration) Check(ctx context.Context, in Input) ([]*pluginv1.Detection, error) {
	parts, err := capped(in.Text, openAIChars)
	if err != nil {
		return nil, err
	}
	var (
		mu   sync.Mutex
		best float64
		cat  string
	)
	calls := make([]func(context.Context) error, len(parts))
	for i, part := range parts {
		calls[i] = func(ctx context.Context) error {
			score, category, err := o.moderate(ctx, part)
			mu.Lock()
			if score > best {
				best, cat = score, category
			}
			mu.Unlock()
			return err
		}
	}
	err = fanOut(ctx, calls)
	if best < 0.1 {
		return nil, err
	}
	return []*pluginv1.Detection{det("openai", idToxic, best, cat)}, err
}

// moderate returns the highest category score of one chunk.
func (o *OpenAIModeration) moderate(ctx context.Context, text string) (best float64, cat string, err error) {
	raw, err := o.limit.postJSON(ctx, strings.TrimRight(o.BaseURL, "/")+"/moderations", map[string]any{"model": o.Model, "input": text},
		map[string]string{"Authorization": "Bearer " + o.Key}, nil)
	if err != nil {
		return 0, "", err
	}
	var r struct {
		Results []struct {
			Scores map[string]float64 `json:"category_scores"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return 0, "", fmt.Errorf("decode: %w", err)
	}
	if len(r.Results) == 0 {
		return 0, "", errors.New("no moderation result in the reply")
	}
	for _, res := range r.Results {
		for k, v := range res.Scores {
			if v > best {
				best, cat = v, k
			}
		}
	}
	return best, cat, nil
}
