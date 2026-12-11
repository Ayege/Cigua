package app

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// storeErrors are the errors a use case returns when a bounded store fails:
// Full for ports.ErrCapacity, Limit for ports.ErrLimit and Failed, wrapping
// the cause, for anything else.
type storeErrors struct{ Full, Limit, Failed error }

// wrap maps err to e. For an unexpected failure it first calls onError(op),
// when set.
func (e storeErrors) wrap(err error, op string, onError func(string)) error {
	switch {
	case errors.Is(err, ports.ErrCapacity):
		return e.Full
	case errors.Is(err, ports.ErrLimit):
		return e.Limit
	}
	if onError != nil {
		onError(op)
	}
	return fmt.Errorf("%w: %v", e.Failed, err)
}

// toStrings keeps the strings of a JSON list (policy output, MCP config
// args).
// slidingWindow is a sliding-window rate limit: the times of the events it
// admitted that are still within the window.
type slidingWindow []time.Time

// admit drops the times span or more before now and admits an event at now
// when fewer than limit remain.
func (w *slidingWindow) admit(now time.Time, span time.Duration, limit int) bool {
	kept := (*w)[:0]
	for _, t := range *w {
		if now.Sub(t) < span {
			kept = append(kept, t)
		}
	}
	*w = kept
	if len(kept) >= limit {
		return false
	}
	*w = append(kept, now)
	return true
}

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
		return "[redacted " + strconv.Itoa(s.End-s.Start) + " bytes]"
	}
	e := string(body[s.Start:s.End])
	if len(e) > 80 {
		e = e[:77] + "..."
	}
	return strings.ReplaceAll(e, "\n", " ")
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// profileInput is the runtime rule's profile, the typed ProfileInput as a
// map. The runtime input is not typed yet (B140) and is built on every
// inspection, so the map is built straight from the profile, without the
// typed value in between; TestProfileInputMatchesItsType keeps the two the
// same.
func profileInput(p domain.Profile, d domain.Direction) map[string]any {
	rules := make(map[string]any, len(p.Detections))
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

// stringsToAny converts ss for a Rego input. It never returns nil: a nil
// slice reaches Rego as null, not as an empty list (B395).
func stringsToAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}
