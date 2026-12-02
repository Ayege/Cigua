package app

import (
	"sort"
	"strings"

	"github.com/ayege/cigua/core/domain"
)

// toStrings converts a policy output list to strings.
func toStrings(v any) []string {
	arr, _ := v.([]any)
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func asMaps(v any) []map[string]any {
	arr, _ := v.([]any)
	out := make([]map[string]any, 0, len(arr))
	for _, x := range arr {
		if m, ok := x.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

func directionsInclude(ds []domain.Direction, d domain.Direction) bool {
	if len(ds) == 0 {
		return true
	}
	for _, x := range ds {
		if x == d {
			return true
		}
	}
	return false
}

// excerpt returns a short evidence string for a span. Sensitive-data evidence
// is never echoed; other evidence is truncated to 80 bytes.
func excerpt(body []byte, spans []domain.Span, cat domain.Category) string {
	if len(spans) == 0 || len(body) == 0 {
		return ""
	}
	s := spans[0]
	if s.Start < 0 || s.End > len(body) || s.Start >= s.End {
		return ""
	}
	if cat == domain.CategorySensitiveData {
		return "[redacted " + itoa(s.End-s.Start) + " bytes]"
	}
	e := string(body[s.Start:s.End])
	if len(e) > 80 {
		e = e[:77] + "..."
	}
	return strings.ReplaceAll(e, "\n", " ")
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// profileInput renders a profile for Rego.
func profileInput(p domain.Profile, d domain.Direction) map[string]any {
	rules := map[string]any{}
	for id, r := range p.Detections {
		rules[string(id)] = map[string]any{"enabled": r.Enabled, "action": r.Action.String(), "threshold": r.Threshold,
			"min_detectors": max(r.MinDetectors, 1)}
	}
	return map[string]any{
		"name":                p.Name,
		"default_action":      p.DefaultAction.String(),
		"failure_mode":        string(p.FailureMode(d)),
		"rules":               rules,
		"fail_on":             p.FailOn.String(),
		"max_risk_score":      p.MaxRiskScore,
		"max_risk_regression": p.MaxRiskRegression,
		"allowed_topics":      stringsToAny(p.AllowedTopics),
		"blocked_topics":      stringsToAny(p.BlockedTopics),
	}
}

func stringsToAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}
