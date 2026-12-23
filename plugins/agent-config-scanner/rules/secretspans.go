package rules

import (
	"bytes"
	"regexp"
	"slices"

	"github.com/ayege/cigua/core/domain"
)

// Secrets finds the text that the secret rules match (the patterns behind
// CG-SC-005), for a caller that takes the values out of a text before it
// leaves the machine: the skill judge (ADR-0077). It is the rules' own
// patterns, not a copy, so a pattern added to the rules is redacted too.
type Secrets struct{}

// envValue is a value of a NAME=value line that is a literal and no code:
// no call, index, field or variable reference.
var envValue = regexp.MustCompile(`^[A-Za-z0-9+/_=!@%^&*~-]+$`)

// SecretSpans returns the spans of b that hold a value the secret rules
// match, in order and not overlapping: a token in a service's own form, the
// value of a key, token, secret or password assignment, the password of a
// URL, and the value of a NAME=value line whose name says it is a secret
// when the value is a literal with a digit in it. It leaves out nothing
// that the rules hold for a sample or a placeholder ("your-key-here",
// digits in order): a real value can look like one, and taking a
// placeholder out costs the reader nothing. A reference to a variable
// ($NAME, ${NAME}) is no value and stays.
func (Secrets) SecretSpans(b []byte) []domain.Span {
	var out []domain.Span
	for _, p := range secretPatterns {
		eachMatch(p.re, b, func(loc []int) bool {
			out = append(out, domain.Span{Start: loc[0], End: loc[1]})
			return true
		})
	}
	if mayMatch(genericSecret, fold(b)) {
		eachSubmatch(genericSecret, b, func(m []int) bool {
			out = append(out, domain.Span{Start: m[4], End: m[5]})
			return true
		})
	}
	eachSubmatch(urlPassword, b, func(m []int) bool {
		if !bytes.ContainsAny(b[m[2]:m[2]+1], "$%{<*") {
			out = append(out, domain.Span{Start: m[2], End: m[3]})
		}
		return true
	})
	eachSubmatch(envSecret, b, func(m []int) bool {
		val := b[m[4]:m[5]]
		if !envNotSecret.Match(b[m[2]:m[3]]) && envValue.Match(val) && bytes.ContainsAny(val, "0123456789") {
			out = append(out, domain.Span{Start: m[4], End: m[5]})
		}
		return true
	})
	return mergeSpans(out)
}

// mergeSpans sorts spans and joins those that overlap or touch.
func mergeSpans(s []domain.Span) []domain.Span {
	slices.SortFunc(s, func(a, b domain.Span) int { return a.Start - b.Start })
	var out []domain.Span
	for _, x := range s {
		if n := len(out); n > 0 && x.Start <= out[n-1].End {
			out[n-1].End = max(out[n-1].End, x.End)
			continue
		}
		out = append(out, x)
	}
	return out
}
