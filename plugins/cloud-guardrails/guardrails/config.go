package guardrails

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/outbound/credentials"
)

// configReader is a backend that can read what its cloud configuration
// checks: a Bedrock guardrail (GetGuardrail) or a Model Armor template
// (GetTemplate). Both need a read permission the inspection does not.
type configReader interface {
	Backend
	// configured lists the ids the cloud configuration checks.
	configured(ctx context.Context) ([]string, error)
}

// CheckConfigs reads, for each backend that can, what its guardrail or
// template checks and compares it with the ids the backend declares (its
// CIGUA_*_DETECTIONS list, or every id it maps when the list is unset), so a
// wrong list does not overstate coverage (B353). mode is
// CIGUA_CLOUD_GUARDRAILS_VERIFY: "" or "off" reads nothing; "warn" logs a
// mismatch or a failed read; "refuse" returns them as an error, and the
// plugin does not start.
func CheckConfigs(ctx context.Context, backends []Backend, mode string, logf func(string, ...any)) error {
	switch mode {
	case "", "off":
		return nil
	case "warn", "refuse":
	default:
		return fmt.Errorf("CIGUA_CLOUD_GUARDRAILS_VERIFY: %q is not off, warn or refuse", mode)
	}
	var errs []error
	for _, b := range backends {
		r, ok := b.(configReader)
		if !ok {
			continue
		}
		var problem error
		if checked, err := r.configured(ctx); err != nil {
			problem = fmt.Errorf("%s: could not read what its cloud configuration checks: %w", b.Name(), err)
		} else if m := mismatch(b.IDs(), checked); m != "" {
			problem = fmt.Errorf("%s: %s", b.Name(), m)
		}
		switch {
		case problem == nil:
		case mode == "warn":
			logf("WARNING: %v", problem)
		default:
			errs = append(errs, problem)
		}
	}
	return errors.Join(errs...)
}

// mismatch says how the ids a backend declares differ from those its cloud
// configuration checks; "" when they are the same.
func mismatch(declared, checked []string) string {
	claimed := slices.DeleteFunc(slices.Clone(declared), func(id string) bool { return slices.Contains(checked, id) })
	unlisted := slices.DeleteFunc(slices.Clone(checked), func(id string) bool { return slices.Contains(declared, id) })
	var out []string
	if len(claimed) > 0 {
		out = append(out, "declared but not checked by its cloud configuration, so coverage would be overstated: "+strings.Join(claimed, ", "))
	}
	if len(unlisted) > 0 {
		out = append(out, "checked by its cloud configuration but not declared, so a finding fails the backend: "+strings.Join(unlisted, ", "))
	}
	return strings.Join(out, "; ")
}

// inOrder lists the ids of m that are in set, in m's order.
func inOrder(m mapping, set map[string]bool) []string {
	return slices.DeleteFunc(m.ids(nil), func(id string) bool { return !set[id] })
}

// getJSON gets u once, outside the inspection's circuits.
func getJSON(ctx context.Context, u string, headers map[string]string, sign func(*http.Request, []byte) error) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if sign != nil {
		if err := sign(req, nil); err != nil {
			return nil, err
		}
	}
	return do(req)
}

// configured reads the guardrail's version with GetGuardrail (bedrock:GetGuardrail)
// and maps its policies as Check maps their assessments.
func (b *Bedrock) configured(ctx context.Context) ([]string, error) {
	if b.ControlEndpoint == "" {
		return nil, errors.New("no control plane endpoint")
	}
	u := strings.TrimRight(b.ControlEndpoint, "/") + "/guardrails/" + url.PathEscape(b.ID) + "?guardrailVersion=" + url.QueryEscape(b.Version)
	now := time.Now
	if b.Now != nil {
		now = b.Now
	}
	raw, err := getJSON(ctx, u, nil, func(r *http.Request, body []byte) error {
		return credentials.SigV4{Region: b.Region, Service: bedrockService}.Sign(r.Method, r.URL, r.Header, body, b.Creds, now())
	})
	if err != nil {
		return nil, err
	}
	type filter struct {
		Type, InputStrength, OutputStrength string
		InputEnabled, OutputEnabled         *bool
	}
	// entry is a topic, a word, a word list, a sensitive data type or a regex;
	// unset, a side is on.
	type entry struct{ InputEnabled, OutputEnabled *bool }
	var g struct {
		ContentPolicy struct {
			Filters []filter `json:"filters"`
		} `json:"contentPolicy"`
		TopicPolicy struct {
			Topics []entry `json:"topics"`
		} `json:"topicPolicy"`
		WordPolicy struct {
			Words            []entry `json:"words"`
			ManagedWordLists []entry `json:"managedWordLists"`
		} `json:"wordPolicy"`
		SensitiveInformationPolicy struct {
			PiiEntities []entry `json:"piiEntities"`
			Regexes     []entry `json:"regexes"`
		} `json:"sensitiveInformationPolicy"`
		ContextualGroundingPolicy struct {
			Filters []struct {
				Enabled *bool `json:"enabled"`
			} `json:"filters"`
		} `json:"contextualGroundingPolicy"`
	}
	if err := json.Unmarshal(raw, &g); err != nil {
		return nil, fmt.Errorf("decode GetGuardrail: %w", err)
	}
	on := func(strength string, enabled *bool) bool {
		return strength != "" && strength != "NONE" && (enabled == nil || *enabled)
	}
	// The ids but prompt attacks are claimed for prompts and replies alike, so
	// a policy counts only when it runs on both sides.
	both := func(es []entry) bool {
		return slices.ContainsFunc(es, func(e entry) bool {
			return (e.InputEnabled == nil || *e.InputEnabled) && (e.OutputEnabled == nil || *e.OutputEnabled)
		})
	}
	set := map[string]bool{}
	for _, f := range g.ContentPolicy.Filters {
		switch {
		case f.Type == "PROMPT_ATTACK": // input only
			set[idInjection] = set[idInjection] || on(f.InputStrength, f.InputEnabled)
			set[idIndirect] = set[idInjection]
		case on(f.InputStrength, f.InputEnabled) && on(f.OutputStrength, f.OutputEnabled):
			set[idToxic] = true
		}
	}
	w, s := g.WordPolicy, g.SensitiveInformationPolicy
	set[idToxic] = set[idToxic] || both(w.ManagedWordLists)
	set[idTopic] = both(g.TopicPolicy.Topics) || both(w.Words)
	set[idPII] = both(s.PiiEntities) || both(s.Regexes)
	set[idGround] = slices.ContainsFunc(g.ContextualGroundingPolicy.Filters, func(f struct {
		Enabled *bool `json:"enabled"`
	}) bool {
		return f.Enabled == nil || *f.Enabled
	})
	return inOrder(bedrockMapping, set), nil
}

// configured reads the template with GetTemplate (modelarmor.templates.get)
// and maps its filter settings as sanitize maps their results.
func (m *ModelArmor) configured(ctx context.Context) ([]string, error) {
	tok, err := m.Token()
	if err != nil {
		return nil, err
	}
	raw, err := getJSON(ctx, strings.TrimRight(m.Endpoint, "/")+"/v1/"+m.Template, map[string]string{"Authorization": "Bearer " + tok}, nil)
	if err != nil {
		return nil, err
	}
	type enforcement struct {
		FilterEnforcement string `json:"filterEnforcement"`
	}
	var t struct {
		FilterConfig struct {
			RAI struct {
				Filters []json.RawMessage `json:"raiFilters"`
			} `json:"raiSettings"`
			SDP struct {
				Basic    enforcement     `json:"basicConfig"`
				Advanced json.RawMessage `json:"advancedConfig"`
			} `json:"sdpSettings"`
			PI  enforcement `json:"piAndJailbreakFilterSettings"`
			URI enforcement `json:"maliciousUriFilterSettings"`
		} `json:"filterConfig"`
	}
	if err := json.Unmarshal(raw, &t); err != nil {
		return nil, fmt.Errorf("decode GetTemplate: %w", err)
	}
	f := t.FilterConfig
	advanced := len(f.SDP.Advanced) > 0 && string(f.SDP.Advanced) != "null" && string(f.SDP.Advanced) != "{}"
	set := map[string]bool{
		idInjection: f.PI.FilterEnforcement == armorEnabled, idIndirect: f.PI.FilterEnforcement == armorEnabled,
		idURL: f.URI.FilterEnforcement == armorEnabled, idToxic: len(f.RAI.Filters) > 0,
		idPII: f.SDP.Basic.FilterEnforcement == armorEnabled || advanced,
	}
	return inOrder(modelArmorMapping, set), nil
}
