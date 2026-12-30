package domain

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Request values in logs, findings, events and audit records
// (CWE-117). A value a client chose (a model name, an agent or session id,
// a route, a token issuer, a tool name) is capped where it enters a record,
// so it can neither flood the record nor forge a line of it.
const (
	// MaxLibraryVersion bounds the attack library version read from a
	// campaign report: the CRD's bound on status.libraryVersion.
	MaxLibraryVersion = 64
	// MaxFieldBytes bounds one request value.
	MaxFieldBytes = 256
	// MaxTextBytes bounds a text that joins several values: a decision
	// reason, a finding message, an audit detail.
	MaxTextBytes = 1024
)

// ellipsis ends a value that was cut.
const ellipsis = "…"

// CapField returns s fit for a record: control characters (C0, DEL, C1)
// and the Unicode line and paragraph separators (U+2028, U+2029) replaced
// by U+FFFD, invalid UTF-8 replaced by U+FFFD, and at most MaxFieldBytes
// bytes, cut on a UTF-8 boundary and ended with "…" when cut. U+FFFD is
// the character decoders already use for bytes they cannot read, so one
// visible mark covers both, and it cannot be mistaken for a "?" that was
// in the value.
func CapField(s string) string { return CapFieldN(s, MaxFieldBytes) }

// CapFieldN is CapField with a limit of max bytes.
func CapFieldN(s string, max int) string { return capN(s, max, false) }

// capText is CapFieldN for a text of several lines (a finding message):
// line feeds and tabs are kept, every other control character is replaced.
func capText(s string, max int) string { return capN(s, max, true) }

func capN(s string, max int, lines bool) string {
	bad := func(r rune, n int) bool {
		kept := lines && (r == '\n' || r == '\t')
		return r == utf8.RuneError && n == 1 || unsafeRune(r) && !kept
	}
	clean := true
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		if bad(r, n) {
			clean = false
			break
		}
		i += n
	}
	if !clean {
		var b strings.Builder
		for i := 0; i < len(s); {
			r, n := utf8.DecodeRuneInString(s[i:])
			if bad(r, n) {
				r = utf8.RuneError
			}
			b.WriteRune(r)
			i += n
		}
		s = b.String()
	}
	if len(s) <= max {
		return s
	}
	if max < len(ellipsis) {
		return CutUTF8(s, max)
	}
	return CutUTF8(s, max-len(ellipsis)) + ellipsis
}

// unsafeRune reports a character that may break or forge a record line.
func unsafeRune(r rune) bool {
	return unicode.IsControl(r) || r == ' ' || r == ' '
}

// CutUTF8 returns the longest prefix of s of at most n bytes that ends on a
// rune boundary.
func CutUTF8[T ~string | ~[]byte](s T, n int) T {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// capAll caps every element of ss to max bytes, in a new slice.
func capAll(ss []string, max int) []string {
	if ss == nil {
		return nil
	}
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = CapFieldN(s, max)
	}
	return out
}

// capMap caps every key and value of m, in a new map.
func capMap(m map[string]string, valueMax int) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[CapField(k)] = CapFieldN(v, valueMax)
	}
	return out
}

// Capped returns f with the fields that can carry request values capped:
// source, resource kind, name and location, evidence and attributes
// (MaxFieldBytes); title, message and remediation (MaxTextBytes). The message
// and the remediation keep line feeds and tabs, as a scanner's text has
// several lines.
func (f Finding) Capped() Finding {
	f.Title, f.Message = CapFieldN(f.Title, MaxTextBytes), capText(f.Message, MaxTextBytes)
	f.Remediation = capText(f.Remediation, MaxTextBytes)
	f.Evidence = CapField(f.Evidence)
	f.Source = CapField(f.Source)
	f.Resource.Kind, f.Resource.Name, f.Resource.Location = CapField(f.Resource.Kind), CapField(f.Resource.Name), CapField(f.Resource.Location)
	f.Attributes = capMap(f.Attributes, MaxFieldBytes)
	return f
}

// Capped returns e with every string field capped: identities, ids and
// names to MaxFieldBytes, reasons and flow hits to MaxTextBytes each.
func (e DecisionEvent) Capped() DecisionEvent {
	for _, p := range []*string{&e.RequestID, &e.Session, &e.Agent, &e.Route, &e.Profile, &e.DecisionID, &e.Server, &e.Tool,
		&e.Actor, &e.DecidedBy, &e.Detector, &e.GrantID, &e.ApprovalID, &e.Control, &e.FlowMode, &e.FlowMatch, &e.Provenance,
		&e.ProvenanceError, &e.CoverageStatus, &e.ArgsDigest, &e.ParentAgent, &e.ParentSession, &e.RootSession, &e.A2ADelegatedBy} {
		*p = CapField(*p)
	}
	e.TaintedArgs, e.UnexplainedArgs = capAll(e.TaintedArgs, MaxFieldBytes), capAll(e.UnexplainedArgs, MaxFieldBytes)
	e.UnsourcedIDs = capAll(e.UnsourcedIDs, MaxFieldBytes)
	e.Destinations, e.OffAllowlist = capAll(e.Destinations, MaxFieldBytes), capAll(e.OffAllowlist, MaxFieldBytes)
	e.UntrustedInputs = capAll(e.UntrustedInputs, MaxFieldBytes)
	e.Reasons, e.FlowHits = capAll(e.Reasons, MaxTextBytes), capAll(e.FlowHits, MaxTextBytes)
	return e
}

// Capped returns r with actor, action and subject capped to MaxFieldBytes
// and detail values to MaxTextBytes. Audit trails cap before hashing, so
// the stored and the hashed bytes are the same.
func (r AuditRecord) Capped() AuditRecord {
	r.Actor, r.Action, r.Subject = CapField(r.Actor), CapField(r.Action), CapField(r.Subject)
	r.Detail = capMap(r.Detail, MaxTextBytes)
	return r
}
