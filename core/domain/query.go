package domain

import "time"

// Query is the one query model for findings and decisions (ADR-0028). The
// CLI, the Scan API, the console, saved views and alert rules all build it
// from the same grammar (core/app.ParseQuery) and evaluate it the same way.
type Query struct {
	Filters []Filter
	// Text terms match case-insensitively anywhere in the record's text
	// fields (title, message, reasons, evidence); all terms must match.
	Text []string
	// Since and Until bound the record time (zero: unbounded).
	Since, Until time.Time
	// Asc returns the oldest records first (default: newest first).
	Asc bool
	// Limit bounds the page size (0: the store's default).
	Limit int
	// Cursor continues a previous page; it is opaque to callers.
	Cursor string
}

// Op is a filter operator.
type Op int

// Filter operators. Ordered operators compare severities and actions by rank
// and numbers numerically; on other fields they compare strings.
const (
	OpEq       Op = iota // field:value (a "*" in the value makes it a glob)
	OpNe                 // field!=value
	OpGe                 // field>=value
	OpGt                 // field>value
	OpLe                 // field<=value
	OpLt                 // field<value
	OpContains           // field~value (case-insensitive substring)
)

// Filter is one condition. Values holds one value, or several for "any of"
// (field:a,b). Negate inverts the whole filter (-field:value).
type Filter struct {
	Field  string
	Op     Op
	Values []string
	Negate bool
}

// Page is one page of query results.
type Page[T any] struct {
	Items []T
	// Next continues the query; empty when there are no more results.
	Next string
	// Scanned counts records examined, for cost reporting.
	Scanned int
}

// FacetCount is how many matching records have one value of a field.
type FacetCount struct {
	Value string
	Count int
}

// View is a saved query: the one definition the console pages, `--view` in
// the CLI, the Scan API and alert rules render (ADR-0028).
type View struct {
	Name        string
	Collection  string // "findings" or "decisions"
	Query       string // the query language (app.FieldSet.Parse)
	Columns     []string
	Description string
}
