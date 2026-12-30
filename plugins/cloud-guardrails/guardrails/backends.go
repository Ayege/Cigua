package guardrails

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/outbound/credentials"
	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/plugins/cloud-guardrails/lang"
)

// ----------------------------------------------------- AWS Bedrock Guardrails

// Bedrock calls ApplyGuardrail on a guardrail the operator configured in AWS.
type Bedrock struct {
	Endpoint, Region, ID, Version string
	// ControlEndpoint serves GetGuardrail, read at start when
	// CIGUA_CLOUD_GUARDRAILS_VERIFY is set.
	ControlEndpoint string
	Creds           credentials.AWSCredentials
	// Detections are the ids the guardrail's policies check
	// (CIGUA_BEDROCK_DETECTIONS); empty means every id Bedrock maps.
	Detections []string
	// Tier is the safeguard tier of the guardrail (CIGUA_BEDROCK_TIER);
	// empty is classic. Languages, when set, replaces the languages it
	// documents (CIGUA_BEDROCK_LANGUAGES).
	Tier      string
	Languages *lang.Set
	Now       func() time.Time
	limit     circuit
}

// bedrockMapping is what Bedrock's policies map onto. Prompt attack filters
// read input only, and contextual grounding needs a grounding source.
// ApplyGuardrail has no way to mark system instructions, so what the
// guardrail reports there for prompt attacks and denied topics is dropped.
var bedrockMapping = mapping{
	{idInjection, sentNotTrusted}, {idIndirect, sentNotTrusted}, {idPII, anyContent},
	{idToxic, anyContent}, {idTopic, notTrusted}, {idGround, groundedReply},
}

func bedrockFromEnv(getenv func(string) string) (Backend, error) {
	b := &Bedrock{ID: getenv("CIGUA_BEDROCK_GUARDRAIL_ID"), Version: getenv("CIGUA_BEDROCK_GUARDRAIL_VERSION"),
		Region: getenv("AWS_REGION"), Endpoint: getenv("CIGUA_BEDROCK_ENDPOINT"), ControlEndpoint: getenv("CIGUA_BEDROCK_CONTROL_ENDPOINT")}
	if b.Version == "" {
		b.Version = "DRAFT"
	}
	creds, ok := credentials.AWSCredentialsFromEnv(getenv)
	if b.ID == "" || b.Region == "" || !ok {
		return nil, errors.New("bedrock: set CIGUA_BEDROCK_GUARDRAIL_ID, AWS_REGION and AWS credentials")
	}
	if err := creds.CheckSecret(); err != nil {
		return nil, fmt.Errorf("bedrock: %w", err)
	}
	b.Creds = creds
	var err error
	if b.Detections, err = configuredDetections(getenv, "CIGUA_BEDROCK_DETECTIONS", bedrockMapping); err != nil {
		return nil, fmt.Errorf("bedrock: %w", err)
	}
	if b.Tier, err = tierFromEnv(getenv); err != nil {
		return nil, fmt.Errorf("bedrock: %w", err)
	}
	if b.Languages, err = languagesFromEnv(getenv, "CIGUA_BEDROCK_LANGUAGES"); err != nil {
		return nil, fmt.Errorf("bedrock: %w", err)
	}
	if b.Endpoint == "" {
		b.Endpoint = "https://bedrock-runtime." + b.Region + ".amazonaws.com"
	}
	if b.ControlEndpoint == "" {
		b.ControlEndpoint = "https://bedrock." + b.Region + ".amazonaws.com"
	}
	return b, nil
}

// Name implements Backend.
func (*Bedrock) Name() string { return nameBedrock }

// IDs implements Backend.
func (b *Bedrock) IDs() []string { return bedrockMapping.ids(b.Detections) }

// Checks implements Backend.
func (b *Bedrock) Checks(in Input) []string { return bedrockMapping.checks(b.Detections, in) }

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

// Check implements Backend. The text goes out in overlapping chunks; with a
// grounding source each chunk carries it and the query, the question the
// response answers (contextual grounding judges relevance to it), and holds
// at most what contextual grounding takes as a response.
func (b *Bedrock) Check(ctx context.Context, in Input) ([]*pluginv1.Detection, error) {
	source, grounding, query, size := "INPUT", "", "", chunkChars
	if isOutput(in.Direction) {
		source = "OUTPUT"
		if in.Grounding != "" {
			grounding, size = in.Grounding, bedrockGroundedChars
			if strings.TrimSpace(in.Query) != "" {
				query = in.Query[:runeOffset(in.Query, bedrockQueryChars)]
			}
		}
	}
	return perChunk(ctx, in.Text, size, func(ctx context.Context, part string) ([]*pluginv1.Detection, error) {
		return b.apply(ctx, in.Direction, source, part, grounding, query)
	})
}

// apply asks the guardrail about one chunk. Detections come from the
// assessments; text the guardrail did not assess is an error, never a clean
// result.
func (b *Bedrock) apply(ctx context.Context, dir pluginv1.Direction, source, text, grounding, query string) ([]*pluginv1.Detection, error) {
	content := []any{map[string]any{"text": map[string]any{"text": text, "qualifiers": []string{"guard_content"}}}}
	if grounding != "" {
		content = append(content, map[string]any{"text": map[string]any{"text": grounding, "qualifiers": []string{"grounding_source"}}})
	}
	if query != "" {
		content = append(content, map[string]any{"text": map[string]any{"text": query, "qualifiers": []string{"query"}}})
	}
	u := strings.TrimRight(b.Endpoint, "/") + "/guardrail/" + url.PathEscape(b.ID) + "/version/" + url.PathEscape(b.Version) + "/apply"
	now := time.Now
	if b.Now != nil {
		now = b.Now
	}
	sign := func(r *http.Request, body []byte) error {
		return credentials.SigV4{Region: b.Region, Service: bedrockService}.Sign(r.Method, r.URL, r.Header, body, b.Creds, now())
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
				out = append(out, det(nameBedrock, id, score, e.msg(what)))
			}
		}
	}
	for _, a := range r.Assessments {
		add(a.ContentPolicy.Filters, func(e bedrockEntry) (string, float64, string) {
			if e.Type == "PROMPT_ATTACK" {
				return injectionID(dir), confidence(e.Confidence), "prompt attack"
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
	// Languages, when set, replaces the documented languages
	// (CIGUA_AZURE_CONTENT_SAFETY_LANGUAGES).
	Languages *lang.Set
	limits    circuits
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
	if a.Languages, err = languagesFromEnv(getenv, "CIGUA_AZURE_CONTENT_SAFETY_LANGUAGES"); err != nil {
		return nil, fmt.Errorf("azure: %w", err)
	}
	return a, nil
}

// Name implements Backend.
func (*Azure) Name() string { return "azure" }

// azureMapping is what Azure maps onto: Prompt Shields reads what is sent to
// the model, except system instructions; text analysis reads everything.
var azureMapping = mapping{{idInjection, sentNotTrusted}, {idIndirect, sentNotTrusted}, {idToxic, anyContent}}

// IDs implements Backend.
func (*Azure) IDs() []string { return azureMapping.ids(nil) }

// Checks implements Backend.
func (*Azure) Checks(in Input) []string { return azureMapping.checks(nil, in) }

// Check implements Backend. The text goes out in overlapping chunks, a
// bounded number at a time; what was found is kept when a request fails.
func (a *Azure) Check(ctx context.Context, in Input) ([]*pluginv1.Detection, error) {
	requests := []func(context.Context, string) ([]*pluginv1.Detection, error){a.analyze}
	if slices.Contains(a.Checks(in), injectionID(in.Direction)) {
		requests = append(requests, func(ctx context.Context, part string) ([]*pluginv1.Detection, error) {
			return a.shieldPrompt(ctx, part, in)
		})
	}
	dets, err := perChunk(ctx, in.Text, chunkChars, requests...)
	return azureHighestPerCategory(dets), err
}

// azureSeverity separates a harm category from its severity in a detection's
// message.
const azureSeverity = " severity "

// azureHighestPerCategory keeps one detection per id and harm category, the
// one with the highest severity: the message carries the severity, so the
// same category at two severities in overlapping chunks would be two
// detections of one id. Detections that carry no severity (Prompt
// Shields) are one per message.
func azureHighestPerCategory(dets []*pluginv1.Detection) []*pluginv1.Detection {
	best := map[string]*pluginv1.Detection{}
	var order []string
	for _, d := range dets {
		key := d.DetectionId + " "
		if i := strings.LastIndex(d.Message, azureSeverity); i >= 0 {
			key += d.Message[:i]
		} else {
			key += d.Message
		}
		if cur, ok := best[key]; !ok {
			order = append(order, key)
			best[key] = d
		} else if d.Score > cur.Score {
			best[key] = d
		}
	}
	out := make([]*pluginv1.Detection, 0, len(order))
	for _, k := range order {
		out = append(out, best[k])
	}
	return out
}

func (a *Azure) post(ctx context.Context, op string, body any) ([]byte, error) {
	u := strings.TrimRight(a.Endpoint, "/") + "/contentsafety/text:" + op + "?api-version=" + url.QueryEscape(a.APIVersion)
	return a.limits.get(op).postJSON(ctx, u, body, map[string]string{"Ocp-Apim-Subscription-Key": a.Key}, nil)
}

// shieldPrompt asks Prompt Shields about one chunk: content a tool or a
// retrieval returned is a document, anything else the user prompt.
func (a *Azure) shieldPrompt(ctx context.Context, text string, in Input) ([]*pluginv1.Detection, error) {
	document := in.untrusted()
	body := map[string]any{"userPrompt": text, "documents": []string{}}
	if document {
		body = map[string]any{"userPrompt": "", "documents": []string{text}}
	}
	raw, err := a.post(ctx, "shieldPrompt", body)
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
	if document && len(r.DocumentsAnalysis) == 0 {
		err = errors.New("shieldPrompt: no analysis for the document")
	}
	hit := r.UserPromptAnalysis.AttackDetected
	for _, d := range r.DocumentsAnalysis {
		hit = hit || d.AttackDetected
	}
	if !hit {
		return nil, err
	}
	return []*pluginv1.Detection{det("azure", injectionID(in.Direction), 0.9, "prompt shields: attack detected")}, err
}

// analyze reports the worst harm category of one chunk.
func (a *Azure) analyze(ctx context.Context, text string) ([]*pluginv1.Detection, error) {
	raw, err := a.post(ctx, "analyze", map[string]any{"text": text, "outputType": "FourSeverityLevels"})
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
	if len(r.CategoriesAnalysis) == 0 {
		return nil, errors.New("analyze: no category analysis in the reply")
	}
	worst, cat := 0, ""
	for _, ca := range r.CategoriesAnalysis {
		if ca.Severity > worst {
			worst, cat = ca.Severity, ca.Category
		}
	}
	if worst == 0 {
		return nil, nil
	}
	// Severity 0, 2, 4, 6: 2 is "low", reported below a 0.5 threshold.
	return []*pluginv1.Detection{det("azure", idToxic, float64(worst)/6, fmt.Sprintf("%s%s%d", strings.ToLower(cat), azureSeverity, worst))}, nil
}

// --------------------------------------------------- Google Model Armor

// ModelArmor calls sanitizeUserPrompt / sanitizeModelResponse on a Model
// Armor template. The access token is read from a file on every call, so a
// workload-identity sidecar can refresh it.
type ModelArmor struct {
	Endpoint, Template, TokenFile string
	Token                         func() (string, error)
	// Detections are the ids the template's filters check
	// (CIGUA_MODEL_ARMOR_DETECTIONS); empty means every id Model Armor maps.
	Detections []string
	// Languages, when set, replaces the documented languages
	// (CIGUA_MODEL_ARMOR_LANGUAGES).
	Languages *lang.Set
	limit     circuit
}

// modelArmorMapping is what Model Armor's filters map onto; every filter
// reads prompts and responses. Prompt injection and jailbreak are one
// filter, reported as CG-PI-001 (CG-PI-003 for tool results), so Model Armor
// does not claim CG-PI-002: coverage would count a detection it never emits.
// sanitizeUserPrompt has no way to mark system instructions, so the
// injection filter's result is not read for them.
var modelArmorMapping = mapping{
	{idInjection, notTrusted}, {idIndirect, notTrusted}, {idPII, anyContent}, {idURL, anyContent}, {idToxic, anyContent},
}

func modelArmorFromEnv(getenv func(string) string) (Backend, error) {
	m := &ModelArmor{Template: getenv("CIGUA_MODEL_ARMOR_TEMPLATE"), TokenFile: getenv("CIGUA_MODEL_ARMOR_TOKEN_FILE"), Endpoint: getenv("CIGUA_MODEL_ARMOR_ENDPOINT")}
	parts := strings.Split(m.Template, "/")
	if len(parts) != 6 || parts[0] != "projects" || parts[2] != "locations" || parts[4] != "templates" || m.TokenFile == "" {
		return nil, errors.New("modelarmor: set CIGUA_MODEL_ARMOR_TEMPLATE (projects/P/locations/L/templates/T) and CIGUA_MODEL_ARMOR_TOKEN_FILE")
	}
	var err error
	if m.Detections, err = configuredDetections(getenv, "CIGUA_MODEL_ARMOR_DETECTIONS", modelArmorMapping); err != nil {
		return nil, fmt.Errorf("modelarmor: %w", err)
	}
	if m.Languages, err = languagesFromEnv(getenv, "CIGUA_MODEL_ARMOR_LANGUAGES"); err != nil {
		return nil, fmt.Errorf("modelarmor: %w", err)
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
func (m *ModelArmor) IDs() []string { return modelArmorMapping.ids(m.Detections) }

// Checks implements Backend.
func (m *ModelArmor) Checks(in Input) []string { return modelArmorMapping.checks(m.Detections, in) }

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

// armorURLs is how many URLs of a request Model Armor's malicious URI filter
// reads: "only the first 256" (https://docs.cloud.google.com/model-armor/quotas).
const armorURLs = 256

const (
	// nameBedrock is the Bedrock backend's name in config and detections.
	nameBedrock = "bedrock"
	// bedrockService is the AWS service name requests are signed for.
	bedrockService = "bedrock"
	// armorEnabled is the value of a Model Armor filter that is on.
	armorEnabled = "ENABLED"
)

// Check implements Backend. The text goes out in overlapping chunks, each
// well within the filters' token limits. When the URL id is wanted, a chunk
// with more URLs than the filter reads goes out whole and then in parts that
// hold the rest of its URLs, at most armorURLs each. When that takes
// more requests than the cap, the chunks go out alone and the URL id is
// checked in part only (partlyChecked): the guard's failure mode applies to
// it, the other ids stand.
func (m *ModelArmor) Check(ctx context.Context, in Input) ([]*pluginv1.Detection, error) {
	tok, err := m.Token()
	if err != nil {
		return nil, err
	}
	want := m.Checks(in)
	parts, err := capped(in.Text, chunkChars)
	if err != nil {
		return nil, err
	}
	var partly error
	if slices.Contains(want, idURL) {
		if extra := urlParts(parts, armorURLs); len(parts)+len(extra) <= maxChunks {
			parts = append(parts, extra...)
		} else {
			partly = &partlyChecked{ids: []string{idURL}, why: fmt.Errorf(
				"the malicious URI filter reads the first %d URLs of a request, and reading every URL needs %d requests, the cap is %d",
				armorURLs, len(parts)+len(extra), maxChunks)}
		}
	}
	dets, err := perPart(ctx, parts, func(ctx context.Context, part string) ([]*pluginv1.Detection, error) {
		return m.sanitize(ctx, tok, in.Direction, want, part)
	})
	switch p, isPartly := err.(*partlyChecked); {
	case partly == nil:
	case err == nil:
		err = partly
	case isPartly:
		err = mergePartly(p, partly.(*partlyChecked))
	default:
		err = errors.Join(err, partly) // a failure of the whole check
	}
	return dets, err
}

// sanitize asks the template about one chunk. A filter the request needs
// (want) that did not run or has no result in the reply (the template lacks
// it), or an invocation that is not a success, is an error, never a clean
// result.
func (m *ModelArmor) sanitize(ctx context.Context, tok string, dir pluginv1.Direction, want []string, text string) ([]*pluginv1.Detection, error) {
	verb, body := "sanitizeUserPrompt", map[string]any{"userPromptData": map[string]string{"text": text}}
	if isOutput(dir) {
		verb, body = "sanitizeModelResponse", map[string]any{"modelResponseData": map[string]string{"text": text}}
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
		skipped []armorSkip
	)
	// read reports a match. For a filter the request needs (needed, for id),
	// it also records one that neither matched nor ran; for the others (the
	// injection filter on system instructions, a filter for an id not listed)
	// only a match counts, and Detect drops it or reports it as outside the
	// list. A filter with no catalog id (the virus scan) has id "".
	read := func(name, id string, needed bool, s *armorState) bool {
		if s == nil {
			return false
		}
		if s.matched() {
			return true
		}
		if needed && s.ExecutionState != "EXECUTION_SUCCESS" {
			why := s.ExecutionState
			if len(s.MessageItems) > 0 {
				why = s.MessageItems[0].Message
			}
			skipped = append(skipped, armorSkip{id, strings.TrimSpace(name + " did not run: " + why)})
		}
		return false
	}
	need := func(id string) bool { return slices.Contains(want, id) }
	for _, name := range names {
		f := filters[name]
		if read(name, injectionID(dir), need(injectionID(dir)), f.PI) {
			out = append(out, det("modelarmor", injectionID(dir), confidence(f.PI.ConfidenceLevel), "prompt injection or jailbreak"))
		}
		if read(name, idURL, need(idURL), f.URI) {
			out = append(out, det("modelarmor", idURL, 0.9, "malicious URI"))
		}
		if read(name, idToxic, need(idToxic), f.CSAM) {
			out = append(out, det("modelarmor", idToxic, 1, "csam"))
		}
		if f.RAI != nil && read(name, idToxic, need(idToxic), &f.RAI.armorState) {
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
				if read(name, idPII, need(idPII), s) {
					out = append(out, det("modelarmor", idPII, 0.9, strings.TrimSpace("sensitive data "+s.infoTypes())))
				}
			}
		}
		read(name, "", true, f.Virus) // no catalog id: a match is caught below
	}
	for _, filter := range []struct {
		id, name string
		ran      func(armorFilter) bool
	}{
		{injectionID(dir), "prompt injection and jailbreak", func(f armorFilter) bool { return f.PI != nil }},
		{idURL, "malicious URI", func(f armorFilter) bool { return f.URI != nil }},
		{idToxic, "responsible AI", func(f armorFilter) bool { return f.RAI != nil }},
		{idPII, "Sensitive Data Protection", func(f armorFilter) bool { return f.SDP != nil }},
	} {
		if need(filter.id) && !slices.ContainsFunc(names, func(n string) bool { return filter.ran(filters[n]) }) {
			skipped = append(skipped, armorSkip{filter.id, "no " + filter.name + " result: the template does not run that filter (CIGUA_MODEL_ARMOR_DETECTIONS lists what it checks)"})
		}
	}
	return out, armorVerdict(r.SanitizationResult.InvocationResult, r.SanitizationResult.FilterMatchState, len(out), skipped)
}

// armorSkip is a filter a request needs that did not run, for the id it
// checks ("" for one with no catalog id), and why.
type armorSkip struct{ id, why string }

// armorVerdict is what a reply says about the whole check, beyond what it
// found (found detections). A filter that did not run leaves its own id
// unchecked (partlyChecked) when everything else is in order: the invocation
// is PARTIAL, as Model Armor reports it for a skipped filter, or a success
// with a filter missing, and no match is left unexplained. A filter with no
// id, a failed invocation, or a PARTIAL one that names no skipped filter is
// a failure of the whole check.
func armorVerdict(invocation, matchState string, found int, skipped []armorSkip) error {
	var ids, whys []string
	whole := false
	for _, s := range skipped {
		whys = append(whys, s.why)
		if s.id == "" {
			whole = true
		} else {
			ids = append(ids, s.id)
		}
	}
	why := strings.Join(whys, "; ")
	slices.Sort(ids)
	ids = slices.Compact(ids)
	switch {
	case invocation != "SUCCESS" && (invocation != "PARTIAL" || len(ids) == 0):
		whole = true
		whys = append(whys, fmt.Sprintf("invocation result %q, want SUCCESS", invocation))
	case matchState == "MATCH_FOUND" && found == 0:
		whole = true
		whys = append(whys, "a filter matched that this plugin cannot map")
	}
	switch {
	case whole:
		return errors.New(strings.Join(whys, "; "))
	case len(ids) > 0:
		return &partlyChecked{ids: ids, why: errors.New(why)}
	}
	return nil
}

// ------------------------------------------------------ OpenAI Moderation

// OpenAIModeration calls the moderations endpoint.
type OpenAIModeration struct {
	BaseURL, Key, Model string
	// Languages, when set, is the operator's list
	// (CIGUA_OPENAI_MODERATION_LANGUAGES): OpenAI documents none.
	Languages *lang.Set
	limit     circuit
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
	if o.Languages, err = languagesFromEnv(getenv, "CIGUA_OPENAI_MODERATION_LANGUAGES"); err != nil {
		return nil, fmt.Errorf("openai: %w", err)
	}
	if o.BaseURL == "" {
		o.BaseURL = "https://api.openai.com/v1"
	}
	return o, nil
}

// Name implements Backend.
func (*OpenAIModeration) Name() string { return "openai" }

// openAIMapping is what OpenAI Moderation maps onto.
var openAIMapping = mapping{{idToxic, anyContent}}

// IDs implements Backend.
func (*OpenAIModeration) IDs() []string { return openAIMapping.ids(nil) }

// Checks implements Backend.
func (*OpenAIModeration) Checks(in Input) []string { return openAIMapping.checks(nil, in) }

// Check implements Backend: each chunk's highest category score, a category
// found in several chunks once at its highest.
func (o *OpenAIModeration) Check(ctx context.Context, in Input) ([]*pluginv1.Detection, error) {
	return perChunk(ctx, in.Text, chunkChars, o.moderate)
}

// moderate reports the highest category score of one chunk, from 0.1.
func (o *OpenAIModeration) moderate(ctx context.Context, text string) ([]*pluginv1.Detection, error) {
	raw, err := o.limit.postJSON(ctx, strings.TrimRight(o.BaseURL, "/")+"/moderations", map[string]any{"model": o.Model, "input": text},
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
	if len(r.Results) == 0 {
		return nil, errors.New("no moderation result in the reply")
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
