package app

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ayege/cigua/core/domain"
)

// Query language (ADR-0028). One grammar for the CLI, the Scan API, the
// console, saved views and alert rules:
//
//	severity>=high agent:spiffe://acme/* control:flow since:24h -action:allow "send_email"
//
// Terms are separated by spaces and all must match (AND):
//
//	field:value       equals (case-insensitive); "*" makes it a glob; a,b means any of
//	field!=value      not equal
//	field>=value      ordered (severity and action by rank, numbers numerically); also > <= <
//	field~value       contains (case-insensitive)
//	-term             negates the term
//	since:24h until:  time bounds: a duration back from now (s, m, h, d) or an RFC 3339 time or date
//	sort:time         oldest first (default: newest first, sort:-time)
//	limit:100         page size
//	word or "a phrase"  free text in titles, messages, reasons and evidence
//
// Unknown fields are an error, never ignored: a typo must not silently widen
// a query used to decide what is safe.

// Query cost bounds (threat T153).
const (
	MaxQueryLength  = 4096
	MaxQueryTerms   = 32
	MaxFilterValues = 64
	MaxQueryLimit   = 1000
)

// FieldKind says how a field's values compare.
type FieldKind int

// Field kinds.
const (
	FieldText     FieldKind = iota
	FieldSeverity           // ordered by severity rank
	FieldAction             // ordered by action strictness
	FieldNumber             // ordered numerically
	FieldBool               // "true" or "false"
)

// Field is one queryable field of a record type.
type Field[T any] struct {
	Name, Desc string
	Kind       FieldKind
	// Indexed fields have per-value postings in the store: equality on them
	// is answered without reading records, and they can be faceted cheaply.
	Indexed bool
	Get     func(T) []string
}

// FieldSet is the field registry of one record type: the single source for
// parsing, evaluation, store indexes, facets, API docs and CLI help.
type FieldSet[T any] struct {
	Name   string // "findings" or "decisions"
	fields []Field[T]
	byName map[string]int
	ID     func(T) string
	Time   func(T) time.Time
	Text   func(T) []string
}

// NewFieldSet builds a registry. Field names must be unique.
func NewFieldSet[T any](name string, id func(T) string, at func(T) time.Time, text func(T) []string, fields ...Field[T]) *FieldSet[T] {
	fs := &FieldSet[T]{Name: name, fields: fields, byName: map[string]int{}, ID: id, Time: at, Text: text}
	for i, f := range fields {
		if _, dup := fs.byName[f.Name]; dup {
			panic("duplicate query field " + f.Name)
		}
		fs.byName[f.Name] = i
	}
	return fs
}

// Fields returns every field in declaration order.
func (fs *FieldSet[T]) Fields() []Field[T] { return fs.fields }

// Indexed returns the indexed fields in declaration order.
func (fs *FieldSet[T]) Indexed() []Field[T] {
	var out []Field[T]
	for _, f := range fs.fields {
		if f.Indexed {
			out = append(out, f)
		}
	}
	return out
}

// Lookup returns a field by name.
func (fs *FieldSet[T]) Lookup(name string) (Field[T], bool) {
	i, ok := fs.byName[name]
	if !ok {
		return Field[T]{}, false
	}
	return fs.fields[i], true
}

// ErrQuery wraps every query parse and validation error.
var ErrQuery = domain.Refusal(domain.ErrInvalid, "invalid query")

// ErrTooBroad is returned by stores when a query would read more records
// than their bound (threat T153).
var ErrTooBroad = errors.New("query too broad: add indexed filters or a narrower time range")

func queryErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrQuery, fmt.Sprintf(format, a...))
}

// Parse parses the query language against this registry. now anchors
// relative times (since:24h).
func (fs *FieldSet[T]) Parse(s string, now time.Time) (domain.Query, error) {
	var q domain.Query
	if len(s) > MaxQueryLength {
		return q, queryErr("longer than %d characters", MaxQueryLength)
	}
	terms, err := tokenize(s)
	if err != nil {
		return q, err
	}
	if len(terms) > MaxQueryTerms {
		return q, queryErr("more than %d terms", MaxQueryTerms)
	}
	for _, t := range terms {
		if err := fs.term(&q, t, now); err != nil {
			return q, err
		}
	}
	return q, nil
}

type token struct {
	text   string
	quoted bool // the whole term was quoted: free text
}

// tokenize splits on spaces outside double quotes. A quote may also wrap
// just the value (field:"two words").
func tokenize(s string) ([]token, error) {
	var out []token
	var b strings.Builder
	inQuote, quotedWhole, started := false, false, false
	flush := func() {
		if started {
			out = append(out, token{b.String(), quotedWhole})
		}
		b.Reset()
		inQuote, quotedWhole, started = false, false, false
	}
	for _, r := range s {
		switch r {
		case '"':
			if !started || (b.Len() == 1 && b.String() == "-") {
				quotedWhole = b.Len() == 0
			}
			inQuote = !inQuote
			started = true
		case ' ', '\t', '\n':
			if inQuote {
				b.WriteRune(r)
			} else {
				flush()
			}
		default:
			b.WriteRune(r)
			started = true
		}
	}
	if inQuote {
		return nil, queryErr("unterminated quote")
	}
	flush()
	return out, nil
}

// QueryTerm is one term of a query as written, before its field is checked
// against a registry. The console shows each one as a filter chip that can
// be removed on its own.
type QueryTerm struct {
	Neg   bool
	Field string // "" for free text
	Op    domain.Op
	Value string // without quotes
}

// opText is how each operator is written.
var opText = map[domain.Op]string{domain.OpEq: ":", domain.OpNe: "!=", domain.OpGe: ">=", domain.OpGt: ">",
	domain.OpLe: "<=", domain.OpLt: "<", domain.OpContains: "~"}

// OpText is how op is written in a query ("!=", ">=", ":").
func OpText(op domain.Op) string { return opText[op] }

// SplitQuery splits a query into its terms with the grammar Parse uses, so a
// term removed from the list leaves a query that parses the same way. It
// does not check field names.
func SplitQuery(s string) ([]QueryTerm, error) {
	toks, err := tokenize(s)
	if err != nil {
		return nil, err
	}
	out := make([]QueryTerm, 0, len(toks))
	for _, t := range toks {
		text, neg := t.text, false
		if strings.HasPrefix(text, "-") && len(text) > 1 {
			neg, text = true, text[1:]
		}
		field, op, value, ok := splitTerm(text)
		if t.quoted || !ok {
			out = append(out, QueryTerm{Value: strings.TrimSpace(t.text)})
			continue
		}
		out = append(out, QueryTerm{Neg: neg, Field: field, Op: op, Value: strings.Trim(value, `"`)})
	}
	return out, nil
}

// String writes the term back in the query language, quoting a value that
// holds spaces.
func (t QueryTerm) String() string {
	quote := func(v string) string {
		if strings.ContainsAny(v, " \t") {
			return `"` + strings.ReplaceAll(v, `"`, "") + `"`
		}
		return v
	}
	if t.Field == "" {
		return quote(t.Value)
	}
	s := t.Field + opText[t.Op] + quote(t.Value)
	if t.Neg {
		s = "-" + s
	}
	return s
}

// JoinQuery writes terms back as one query.
func JoinQuery(ts []QueryTerm) string {
	parts := make([]string, 0, len(ts))
	for _, t := range ts {
		if s := t.String(); s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, " ")
}

// splitTerm finds the field and operator of a term, or reports free text.
func splitTerm(t string) (field string, op domain.Op, value string, ok bool) {
	i := strings.IndexAny(t, ":<>!~=")
	if i <= 0 {
		return "", 0, "", false
	}
	field = t[:i]
	for _, r := range field {
		if (r < 'a' || r > 'z') && r != '_' && (r < '0' || r > '9') {
			return "", 0, "", false
		}
	}
	rest := t[i:]
	if strings.HasPrefix(rest, ":") && len(rest) > 1 && strings.ContainsRune("<>!~=", rune(rest[1])) {
		rest = rest[1:] // field:>=value
	}
	for _, o := range []struct {
		p  string
		op domain.Op
	}{{">=", domain.OpGe}, {"<=", domain.OpLe}, {"!=", domain.OpNe}, {">", domain.OpGt}, {"<", domain.OpLt}, {"~", domain.OpContains}, {":", domain.OpEq}, {"=", domain.OpEq}} {
		if strings.HasPrefix(rest, o.p) {
			return field, o.op, rest[len(o.p):], true
		}
	}
	return "", 0, "", false
}

func (fs *FieldSet[T]) term(q *domain.Query, t token, now time.Time) error {
	neg := false
	text := t.text
	if strings.HasPrefix(text, "-") && len(text) > 1 {
		neg, text = true, text[1:]
	}
	field, op, value, ok := splitTerm(text)
	if t.quoted || !ok {
		if neg {
			return queryErr("free text cannot be negated (%q); use a field", t.text)
		}
		if text = strings.TrimSpace(text); text != "" {
			q.Text = append(q.Text, strings.ToLower(text))
		}
		return nil
	}
	value = strings.Trim(value, `"`)
	switch field {
	case "since", "until":
		at, err := parseWhen(value, now)
		if err != nil {
			return err
		}
		if field == "since" {
			q.Since = at
		} else {
			q.Until = at
		}
		return nil
	case "sort":
		switch value {
		case "time":
			q.Asc = true
		case "-time":
			q.Asc = false
		default:
			return queryErr("sort supports time and -time, not %q", value)
		}
		return nil
	case "limit":
		n, err := strconv.Atoi(value)
		if err != nil || n <= 0 || n > MaxQueryLimit {
			return queryErr("limit must be 1..%d", MaxQueryLimit)
		}
		q.Limit = n
		return nil
	}
	f, ok := fs.Lookup(field)
	if !ok {
		return queryErr("unknown field %q for %s (see the field list)", field, fs.Name)
	}
	if value == "" {
		return queryErr("field %s has no value", field)
	}
	if op == domain.OpNe {
		op, neg = domain.OpEq, !neg
	}
	vals := []string{value}
	if op == domain.OpEq {
		vals = strings.Split(value, ",")
	}
	if len(vals) > MaxFilterValues {
		return queryErr("more than %d values for %s", MaxFilterValues, field)
	}
	for i, v := range vals {
		vals[i] = strings.ToLower(strings.TrimSpace(v))
		if op >= domain.OpGe && op <= domain.OpLt {
			if _, ok := rank(f.Kind, vals[i]); !ok {
				return queryErr("%q is not an ordered value for %s", v, field)
			}
		}
	}
	q.Filters = append(q.Filters, domain.Filter{Field: field, Op: op, Values: vals, Negate: neg})
	return nil
}

// parseWhen reads a relative duration (24h, 7d) or an absolute time.
func parseWhen(v string, now time.Time) (time.Time, error) {
	if strings.HasSuffix(v, "d") {
		if n, err := strconv.Atoi(strings.TrimSuffix(v, "d")); err == nil && n >= 0 {
			return now.Add(-time.Duration(n) * 24 * time.Hour), nil
		}
	}
	if d, err := time.ParseDuration(v); err == nil && d >= 0 {
		return now.Add(-d), nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, v); err == nil {
			return t, nil
		}
	}
	return time.Time{}, queryErr("time %q: use a duration (24h, 7d) or an RFC 3339 time", v)
}

// rank orders a value of an ordered field; ok is false when the value has no
// order (an unknown severity, or a non-number).
func rank(k FieldKind, v string) (float64, bool) {
	switch k {
	case FieldSeverity:
		s, err := domain.ParseSeverity(v)
		return float64(s), err == nil
	case FieldAction:
		a, err := domain.ParseAction(v)
		return float64(a), err == nil
	case FieldNumber:
		f, err := strconv.ParseFloat(v, 64)
		return f, err == nil
	}
	return 0, true // text compares as strings
}

// Validate reports filters on unknown fields (queries not built by Parse).
func (fs *FieldSet[T]) Validate(q domain.Query) error {
	for _, f := range q.Filters {
		if _, ok := fs.Lookup(f.Field); !ok {
			return queryErr("unknown field %q for %s", f.Field, fs.Name)
		}
	}
	return nil
}

// InRange reports whether a record time is inside the query's bounds.
func InRange(q domain.Query, t time.Time) bool {
	return (q.Since.IsZero() || !t.Before(q.Since)) && (q.Until.IsZero() || t.Before(q.Until))
}

// Match evaluates the whole query on one record.
func (fs *FieldSet[T]) Match(q domain.Query, rec T) bool {
	if !InRange(q, fs.Time(rec)) {
		return false
	}
	for _, flt := range q.Filters {
		f, ok := fs.Lookup(flt.Field)
		if !ok || !MatchValues(f.Kind, flt, f.Get(rec)) {
			return false
		}
	}
	if len(q.Text) > 0 {
		hay := strings.ToLower(strings.Join(fs.Text(rec), "\n"))
		for _, t := range q.Text {
			if !strings.Contains(hay, t) {
				return false
			}
		}
	}
	return true
}

// MatchValues evaluates one filter on a field's values (any value may
// satisfy it). Stores use it on indexed values without decoding records.
func MatchValues(k FieldKind, flt domain.Filter, values []string) bool {
	hit := false
	for _, v := range values {
		if matchOne(k, flt, strings.ToLower(v)) {
			hit = true
			break
		}
	}
	return hit != flt.Negate
}

func matchOne(k FieldKind, flt domain.Filter, v string) bool {
	switch flt.Op {
	case domain.OpEq:
		for _, want := range flt.Values {
			if want == v || (strings.Contains(want, "*") && domain.GlobMatch(want, v)) {
				return true
			}
		}
		return false
	case domain.OpContains:
		return strings.Contains(v, flt.Values[0])
	}
	got, ok := rank(k, v)
	want, _ := rank(k, flt.Values[0])
	if !ok {
		return false
	}
	if k == FieldText {
		c := strings.Compare(v, flt.Values[0])
		got, want = float64(c), 0
	}
	switch flt.Op {
	case domain.OpGe:
		return got >= want
	case domain.OpGt:
		return got > want
	case domain.OpLe:
		return got <= want
	case domain.OpLt:
		return got < want
	}
	return false
}

// EqualityValues returns, for a non-negated plain equality filter on an
// indexed field, the exact values it accepts (no globs). Stores intersect
// postings for these; everything else is checked per record.
func EqualityValues(flt domain.Filter) ([]string, bool) {
	if flt.Negate || flt.Op != domain.OpEq {
		return nil, false
	}
	for _, v := range flt.Values {
		if strings.Contains(v, "*") {
			return nil, false
		}
	}
	return flt.Values, true
}

// DefaultFacetTop is how many values per field a facet count keeps when the
// caller names no number: the Scan API's /v1/facets and cigua --facets.
const DefaultFacetTop = 10

// SortFacets orders facet counts (highest first, then by value) and keeps top.
func SortFacets(m map[string]int, top int) []domain.FacetCount {
	out := make([]domain.FacetCount, 0, len(m))
	for v, n := range m {
		out = append(out, domain.FacetCount{Value: v, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Value < out[j].Value
	})
	if top > 0 && len(out) > top {
		out = out[:top]
	}
	return out
}
