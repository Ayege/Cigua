package guardrails

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/outbound/credentials"
)

// getGuardrail reads the guardrail's version with GetGuardrail
// (bedrock:GetGuardrail).
func (b *Bedrock) getGuardrail(ctx context.Context) ([]byte, error) {
	if b.ControlEndpoint == "" {
		return nil, errors.New("no control plane endpoint")
	}
	u := strings.TrimRight(b.ControlEndpoint, "/") + "/guardrails/" + url.PathEscape(b.ID) + "?guardrailVersion=" + url.QueryEscape(b.Version)
	now := time.Now
	if b.Now != nil {
		now = b.Now
	}
	return getJSON(ctx, u, nil, func(r *http.Request, body []byte) error {
		return credentials.SigV4{Region: b.Region, Service: bedrockService}.Sign(r.Method, r.URL, r.Header, body, b.Creds, now())
	})
}

// getTemplate reads the template with GetTemplate (modelarmor.templates.get).
func (m *ModelArmor) getTemplate(ctx context.Context) ([]byte, error) {
	tok, err := m.Token()
	if err != nil {
		return nil, err
	}
	return getJSON(ctx, strings.TrimRight(m.Endpoint, "/")+"/v1/"+m.Template, map[string]string{"Authorization": "Bearer " + tok}, nil)
}

// languageReader is a backend whose cloud configuration says something about
// the languages it reads.
type languageReader interface {
	Backend
	// languageConfig returns a problem when the configuration supports fewer
	// languages than the backend counts on, and notes for the log.
	languageConfig(ctx context.Context) (problem error, notes []string, err error)
}

// CheckLanguages reads, for each backend that can, what its guardrail or
// template says about languages: a tier with fewer than
// CIGUA_BEDROCK_TIER names is a mismatch, handled as CheckConfigs handles
// one (mode is CIGUA_CLOUD_GUARDRAILS_VERIFY, which CheckConfigs validates),
// and a tier with few languages is noted.
func CheckLanguages(ctx context.Context, backends []Backend, mode string, logf func(string, ...any)) error {
	if mode == "" || mode == "off" {
		return nil
	}
	var errs []error
	for _, b := range backends {
		r, ok := b.(languageReader)
		if !ok {
			continue
		}
		problem, notes, err := r.languageConfig(ctx)
		for _, n := range notes {
			logf("%s: %s", b.Name(), n)
		}
		if err != nil {
			problem = fmt.Errorf("could not read the languages of its cloud configuration: %w", err)
		}
		switch {
		case problem == nil:
		case mode == "warn":
			logf("WARNING: %s: %v", b.Name(), problem)
		default:
			errs = append(errs, fmt.Errorf("%s: %w", b.Name(), problem))
		}
	}
	return errors.Join(errs...)
}

// languageConfig implements languageReader: GetGuardrail names the safeguard
// tier of the content filters, the denied topics and contextual grounding. A
// policy without one is on the classic tier.
func (b *Bedrock) languageConfig(ctx context.Context) (problem error, notes []string, err error) {
	raw, err := b.getGuardrail(ctx)
	if err != nil {
		return nil, nil, err
	}
	type policy struct {
		Filters []json.RawMessage `json:"filters"`
		Topics  []json.RawMessage `json:"topics"`
		Tier    struct {
			Name string `json:"tierName"`
		} `json:"tier"`
	}
	var g struct {
		Content   policy `json:"contentPolicy"`
		Topic     policy `json:"topicPolicy"`
		Grounding policy `json:"contextualGroundingPolicy"`
	}
	if err := json.Unmarshal(raw, &g); err != nil {
		return nil, nil, fmt.Errorf("decode GetGuardrail: %w", err)
	}
	var classic, standard []string
	for _, p := range []struct {
		name string
		policy
	}{{"content filters", g.Content}, {"denied topics", g.Topic}, {"contextual grounding", g.Grounding}} {
		switch {
		case len(p.Filters)+len(p.Topics) == 0:
		case strings.EqualFold(p.Tier.Name, tierStandard):
			standard = append(standard, p.name)
		default:
			classic = append(classic, p.name)
		}
	}
	switch on := strings.Join(classic, ", "); {
	case b.Tier == tierStandard && len(classic) > 0:
		problem = fmt.Errorf("CIGUA_BEDROCK_TIER is standard, but the guardrail runs %s on the classic tier, which reads only %s", on, bedrockClassic)
	case len(classic) > 0:
		notes = append(notes, fmt.Sprintf("the guardrail runs %s on the classic tier, which reads only %s", on, bedrockClassic))
	case len(standard) > 0 && b.Tier != tierStandard:
		notes = append(notes, "the guardrail runs "+strings.Join(standard, ", ")+" on the standard tier: set CIGUA_BEDROCK_TIER=standard to count the languages it reads")
	}
	return problem, notes, nil
}

// languageConfig implements languageReader: a template has multi-language
// detection off unless it says otherwise.
func (m *ModelArmor) languageConfig(ctx context.Context) (problem error, notes []string, err error) {
	raw, err := m.getTemplate(ctx)
	if err != nil {
		return nil, nil, err
	}
	var t struct {
		Metadata struct {
			MultiLanguage struct {
				Enabled bool `json:"enableMultiLanguageDetection"`
			} `json:"multiLanguageDetection"`
		} `json:"templateMetadata"`
	}
	if err := json.Unmarshal(raw, &t); err != nil {
		return nil, nil, fmt.Errorf("decode GetTemplate: %w", err)
	}
	if !t.Metadata.MultiLanguage.Enabled {
		notes = append(notes, "the template has multi-language detection off (templateMetadata.multiLanguageDetection): Google does not say how its filters read other languages than English then; turn it on, or set CIGUA_MODEL_ARMOR_LANGUAGES=en")
	}
	return nil, notes, nil
}
