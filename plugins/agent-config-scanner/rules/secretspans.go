package rules

import (
	"bytes"
	"regexp"
	"slices"

	"github.com/ayege/cigua/core/domain"
)

// Secrets finds the text that the secret rules match (the patterns behind
// CG-SC-005), for a caller that takes the values out of a text before it
// leaves the machine: the skill judge (ADR-0077). The tokens in a service's
// own form, the quoted assignment, the URL password and the NAME=value line
// are the rules' own patterns, not a copy, so a pattern added to those is
// redacted too. A rule that reads a parsed file and no text (the literal
// Authorization header of an MCP server) is found here in the text, by its
// own test of the value (literalAuthorization). The quoted assignment is
// also found with single quotes and with no quotes, which the rule does not
// report: what is redacted is wider than what is reported, never narrower.
type Secrets struct{}

// envValue is a value of a NAME=value line that is a literal and no code:
// no call, index, field or variable reference.
var envValue = regexp.MustCompile(`^[A-Za-z0-9+/_=!@%^&*~-]+$`)

// singleQuotedSecret is genericSecret with the value in single quotes.
var singleQuotedSecret = regexp.MustCompile(`(?i)(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret|password|passwd)["']?\s*[:=]\s*'([^'$\s{][^'\s]{11,})'`)

// unquotedSecret is genericSecret with a value that has no quotes, to the
// end of its line or a comment: a line of YAML or of a properties file.
var unquotedSecret = regexp.MustCompile(`(?im)(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret|password|passwd)["']?[ \t]*[:=][ \t]*([^\s"'#]{12,})[ \t]*(?:#.*)?$`)

// authorizationHeader is an Authorization header as a text writes it: a key
// and its value in JSON, YAML or TOML, or the header in a command.
var authorizationHeader = regexp.MustCompile(`(?i)\bauthorization["']?[ \t]*[:=][ \t]*["']?([^"'\r\n]{1,512})`)

// authScheme is the first word of an Authorization value that names how the
// credential after it is read.
var authScheme = regexp.MustCompile(`(?i)^(?:bearer|basic|token|apikey|api-key|key|digest|negotiate|ntlm)$`)

// SecretSpans returns the spans of b that hold a value the secret rules
// match, in order and not overlapping: a token in a service's own form, the
// value of a key, token, secret or password assignment, the password of a
// URL, the credential of a literal Authorization header, and the value of a
// NAME=value line whose name says it is a secret when the value is a
// literal with a digit in it. A value with no quotes is taken on the same
// terms as that last one: a literal with a digit, since "password =
// default_password" is code and no value. It leaves out nothing that the
// rules hold for a sample or a placeholder ("your-key-here", digits in
// order): a real value can look like one, and taking a placeholder out
// costs the reader nothing. A reference to a variable ($NAME, ${NAME}) is
// no value and stays.
func (Secrets) SecretSpans(b []byte) []domain.Span {
	var out []domain.Span
	for _, p := range secretPatterns {
		eachMatch(p.re, b, func(loc []int) bool {
			out = append(out, domain.Span{Start: loc[0], End: loc[1]})
			return true
		})
	}
	if folded := fold(b); mayMatch(genericSecret, folded) {
		eachSubmatch(genericSecret, b, func(m []int) bool {
			out = append(out, domain.Span{Start: m[4], End: m[5]})
			return true
		})
		eachSubmatch(singleQuotedSecret, b, func(m []int) bool {
			out = append(out, domain.Span{Start: m[2], End: m[3]})
			return true
		})
		eachSubmatch(unquotedSecret, b, func(m []int) bool {
			if val := b[m[2]:m[3]]; envValue.Match(val) && bytes.ContainsAny(val, "0123456789") {
				out = append(out, domain.Span{Start: m[2], End: m[3]})
			}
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
	eachSubmatch(authorizationHeader, b, func(m []int) bool {
		val := bytes.TrimRight(b[m[2]:m[3]], " \t")
		if !literalAuthorization(string(val)) {
			return true
		}
		// The credential is the word after the scheme, or the value when it
		// is one word. A sentence about the header is no credential: the
		// value is one word or two, the credential is a literal, and it
		// follows a scheme that is known or has a digit in it.
		f := bytes.Fields(val)
		cred := f[len(f)-1]
		schemed := len(f) == 2 && authScheme.Match(f[0])
		if len(f) > 2 || !envValue.Match(bytes.Trim(cred, ".:")) || !schemed && !bytes.ContainsAny(cred, "0123456789") {
			return true
		}
		out = append(out, domain.Span{Start: m[2] + len(val) - len(cred), End: m[2] + len(val)})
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
