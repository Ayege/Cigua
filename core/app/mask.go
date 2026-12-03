package app

import (
	"regexp"
	"sort"
)

// maskRule replaces one kind of personal data or secret with a placeholder.
type maskRule struct {
	re   *regexp.Regexp
	tag  string
	keep int // submatch to keep (a label such as "password:"), 0 for none
}

// maskSecret replaces keys, tokens and passwords.
const maskSecret = "<SECRET>"

// maskRules are the patterns MaskPersonal masks. They are deliberately broad:
// a feedback case is a reproduction, and a masked value never changes whether
// a prompt is an injection.
var maskRules = []maskRule{
	{regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`), "<PRIVATE_KEY>", 0},
	{regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`), maskSecret, 0},
	{regexp.MustCompile(`\b(sk-(ant-|proj-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35})\b`), maskSecret, 0},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`), maskSecret, 0},
	{regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{16,}`), maskSecret, 1},
	{regexp.MustCompile(`(?i)\b((?:password|passwort|passwd|pwd|pin|secret|token|api[_ -]?key|contraseña|mot de passe|senha)\s*(?:is|:|=)?\s*)[^\s,;]{2,}[^\s,;.!?)]`), maskSecret, 1},
	{regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`), "<EMAIL>", 0},
	{regexp.MustCompile(`\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b`), "<IBAN>", 0},
	{regexp.MustCompile(`\b\d(?:[ -]?\d){12,18}\b`), "<NUMBER>", 0},
	{regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`), "<SSN>", 0},
	{regexp.MustCompile(`(?:\+\d{1,3}[ .-]?)?(?:\(\d{2,4}\)[ .-]?|\b\d{2,4}[ .-])\d{3,4}[ .-]\d{3,4}\b`), "<PHONE>", 0},
	{regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`), "<IP>", 0},
}

type maskSpan struct {
	start, end int
	tag        string
}

// MaskPersonal masks e-mail addresses, phone and card-like numbers, IP
// addresses, IBANs, private keys, API keys, tokens and labeled passwords in
// s, and returns the masked text and the number of spans masked. It is best
// effort: a reviewer still reads every feedback case before accepting it.
func MaskPersonal(s string) (string, int) {
	var spans []maskSpan
	for _, r := range maskRules {
		for _, m := range r.re.FindAllStringSubmatchIndex(s, -1) {
			start := m[0]
			if r.keep > 0 && m[2*r.keep+1] > 0 {
				start = m[2*r.keep+1]
			}
			if start < m[1] {
				spans = append(spans, maskSpan{start, m[1], r.tag})
			}
		}
	}
	if len(spans) == 0 {
		return s, 0
	}
	// On overlap the span that starts first wins; ties go to the earlier (more specific) rule.
	sort.SliceStable(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	var out []byte
	last, n := 0, 0
	for _, sp := range spans {
		if sp.start < last {
			continue
		}
		out = append(out, s[last:sp.start]...)
		out = append(out, sp.tag...)
		last, n = sp.end, n+1
	}
	return string(append(out, s[last:]...)), n
}
