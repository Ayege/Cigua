package console

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/ayege/cigua/core/domain"
)

// Search limits: a page shows up to MaxRows records ("Show more" doubles
// the limit); a download carries up to MaxDownload.
const (
	DefaultRows = 50
	MaxRows     = 1000
	MaxDownload = 10000
	MaxQuery    = 2000 // bytes of a search query
)

// Collections and download formats of the findings store (ADR-0028).
const (
	collFindings  = "findings"
	collDecisions = "decisions"
	fmtCSV        = "csv"
	fmtJSON       = "json"
	fmtOCSF       = "ocsf"
	fmtSARIF      = "sarif"
)

// facetFields are the facets shown beside each collection, most used first.
// Each is an indexed field of the registry (core/app/fields.go), so the
// store counts it from postings without reading records.
var facetFields = map[string][]string{
	collFindings: {keySeverity, fieldDetection, fieldCategory, "action", fieldControl, fieldCoverage, "agent", "route", "tool",
		"owasp", "owasp_2026", "agentic", "atlas"},
	collDecisions: {"kind", "action", fieldControl, fieldCoverage, fieldDetection, "agent", "route", "tool"},
}

// Field names that both collections facet on.
const (
	fieldControl  = "control"
	fieldCoverage = "coverage"
)

// Other field names the console reads or writes in queries.
const (
	fieldCategory = "category"
	fieldClass    = "class"
	fieldRequest  = "request"
	fieldSince    = "since"
	fieldUntil    = "until"
)

// SearchView is a findings or decisions search (ADR-0028).
type SearchView struct {
	Collection, Query, View string
	Views                   []domain.View
	Table                   Table
	Limit                   int
	More                    string
	Facets                  []FacetGroup
	Exports                 []Link
	Ranges                  []Link // quick time ranges: the query with its since: term replaced
	Examples                []Link // example queries for this collection
	UIDCol                  int    // index of the uid column, -1 if none
	RecordBase              string // path prefix of a record's page
	Configured              bool
	Error                   string
	Suggest                 *Link  // the query with a mistyped field corrected
	Name                    string // a searched name that several objects share
	Named                   []Link // their pages
}

// FacetGroup is the top values of one field; each value narrows the query.
type FacetGroup struct {
	Field  string
	Values []FacetValue
}

// FacetValue is one facet value and the link that filters on it.
type FacetValue struct {
	Value string
	Count int
	Href  string
}

// Link is a labeled href; Current marks the selected one of a group.
type Link struct {
	Label, Href string
	Current     bool
}

// sinceTerm matches a since: term of a query.
var sinceTerm = regexp.MustCompile(`(^|\s)since:\S+`)

// searchRanges are the quick time ranges of the search pages.
var searchRanges = []string{"1h", "24h", "7d", "30d"}

// searchExamples are example queries per collection (ADR-0028 grammar).
var searchExamples = map[string][]string{
	collFindings:  {"severity>=high since:24h", "action:block since:7d", "source:redteam since:30d"},
	collDecisions: {"action:block since:24h", "action:require_approval since:7d", "kind:approval_decided,approval_used since:7d"},
}

// withSince returns query with its since: term set to d.
func withSince(query, d string) string {
	return strings.Join(append(strings.Fields(sinceTerm.ReplaceAllString(query, " ")), "since:"+d), " ")
}

// quoteTerm quotes a query value that contains spaces.
func quoteTerm(v string) string {
	if strings.ContainsAny(v, " \t\"") {
		return `"` + strings.ReplaceAll(v, `"`, "") + `"`
	}
	return v
}

func (s *Server) search(r *http.Request, collection string) SearchView {
	q := r.URL.Query()
	v := SearchView{Collection: collection, Query: q.Get("q"), View: q.Get("view"), Limit: DefaultRows, Configured: true}
	for _, x := range s.Views {
		if x.Collection == collection {
			v.Views = append(v.Views, x)
		}
	}
	if v.View == "" && !q.Has("q") {
		v.Query = "since:24h"
	}
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 {
		v.Limit = min(n, MaxRows)
	}
	cur := ""
	if m := sinceTerm.FindString(v.Query); m != "" {
		cur = strings.TrimPrefix(strings.TrimSpace(m), "since:")
	}
	for _, d := range searchRanges {
		v.Ranges = append(v.Ranges, Link{Label: d, Href: qset(q, "q", withSince(v.Query, d), "limit", ""), Current: d == cur})
	}
	for _, e := range searchExamples[collection] {
		v.Examples = append(v.Examples, Link{Label: e, Href: qset(url.Values{}, "q", e)})
	}
	req := s.withView(Search{Collection: collection, Query: v.Query, View: v.View, Limit: v.Limit, Format: fmtCSV, Columns: s.columnsFor(collection, v.View)})
	v.UIDCol, v.RecordBase = -1, "/"+collection+"/"
	// The query travels in the URL of every link on the page; a very long
	// one breaks them before the store sees it.
	if len(v.Query) > MaxQuery {
		v.Error = "the query is longer than " + strconv.Itoa(MaxQuery) + " characters. Save it as a view (catalog/views.yaml, or a --views-file) and narrow that"
		v.Query = ""
		return v
	}
	t, err := s.Data.Search(r.Context(), req)
	if errors.Is(err, ErrNotConfigured) {
		v.Configured = false
		return v
	}
	if err != nil {
		v.Error = err.Error()
		v.Suggest = s.suggestField(collection, v.Query, v.Error)
		return v
	}
	if v.Name = strings.TrimSpace(q.Get("named")); v.Name != "" {
		v.Named = s.named(r.Context(), v.Name)
	}
	v.Table = t
	for i, h := range t.Header {
		if h == "uid" {
			v.UIDCol = i
		}
	}
	if len(t.Rows) >= v.Limit && v.Limit < MaxRows {
		v.More = qset(q, "limit", strconv.Itoa(min(v.Limit*2, MaxRows)))
	}
	if fs, err := s.Data.Facets(r.Context(), req, facetFields[collection]); err == nil {
		for _, f := range facetFields[collection] {
			g := FacetGroup{Field: f}
			for _, c := range fs[f] {
				term := f + ":" + quoteTerm(c.Value)
				g.Values = append(g.Values, FacetValue{Value: c.Value, Count: c.Count,
					Href: qset(q, "q", strings.TrimSpace(v.Query+" "+term), "limit", "")})
			}
			if len(g.Values) > 0 {
				v.Facets = append(v.Facets, g)
			}
		}
	}
	formats := []string{fmtCSV, fmtJSON}
	if collection == collFindings {
		formats = []string{fmtCSV, fmtOCSF, fmtSARIF}
	}
	for _, f := range formats {
		v.Exports = append(v.Exports, Link{Label: strings.ToUpper(f),
			Href: "/findings/export" + qset(url.Values{"collection": {collection}}, "q", v.Query, "view", v.View, "format", f)})
	}
	return v
}

// ActivityView is the decision log, or one agent's timeline.
type ActivityView struct {
	Agent, Session, Since string
	Items                 []ActivityItem
	Search                SearchView
	Configured            bool
	Error                 string
}

func (s *Server) activity(r *http.Request, _ *Snapshot, _ user) any {
	q := r.URL.Query()
	v := ActivityView{Agent: strings.TrimSpace(q.Get("agent")), Session: strings.TrimSpace(q.Get("session")), Since: q.Get(fieldSince), Configured: true}
	if v.Since == "" {
		v.Since = "24h"
	}
	if v.Agent == "" {
		v.Search = s.search(r, collDecisions)
		v.Configured = v.Search.Configured
		return v
	}
	items, err := s.Data.Activity(r.Context(), v.Agent, v.Session, v.Since)
	switch {
	case errors.Is(err, ErrNotConfigured):
		v.Configured = false
	case err != nil:
		v.Error = err.Error()
	default:
		v.Items = items
	}
	return v
}

// withView expands a saved view the console knows into the query it sends,
// as the store would (the view's query, then the page's query), so a user
// view (--views-file) works against a store that was not given the file. A
// name the console does not know goes to the store as is, which reports it.
func (s *Server) withView(req Search) Search {
	for _, v := range s.Views {
		if v.Name == req.View && v.Collection == req.Collection {
			req.Query, req.View = strings.TrimSpace(v.Query+" "+req.Query), ""
			break
		}
	}
	return req
}

// exportTypes are the download formats and their file extensions.
var exportTypes = map[string]string{fmtCSV: fmtCSV, fmtJSON: "jsonl", fmtOCSF: "jsonl", fmtSARIF: fmtSARIF}

func (s *Server) export(w http.ResponseWriter, r *http.Request, _ user) {
	q := r.URL.Query()
	coll, format := q.Get("collection"), q.Get("format")
	ext, ok := exportTypes[format]
	if (coll != collFindings && coll != collDecisions) || !ok || (coll == collDecisions && (format == fmtOCSF || format == fmtSARIF)) {
		s.fail(w, http.StatusBadRequest, "Bad request", "Choose findings (csv, ocsf, sarif) or decisions (csv, json).")
		return
	}
	b, ctype, err := s.Data.Export(r.Context(), s.withView(Search{Collection: coll, Query: q.Get("q"), View: q.Get("view"), Format: format, Limit: MaxDownload}))
	if errors.Is(err, ErrNotConfigured) {
		s.fail(w, http.StatusNotFound, "Search is not configured", "Start the console with --store-api URL and a query key in CIGUA_CONSOLE_QUERY_KEY.")
		return
	}
	if err != nil {
		s.fail(w, http.StatusBadGateway, "Export failed", err.Error())
		return
	}
	if ctype == "" {
		ctype = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", `attachment; filename="cigua-`+coll+"."+ext+`"`)
	_, _ = w.Write(b)
}
