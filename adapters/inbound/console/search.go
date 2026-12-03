package console

import (
	"errors"
	"net/http"
	"net/url"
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

// facetFields are the facets shown beside each collection.
var facetFields = map[string][]string{
	collFindings:  {"severity", "detection", "action", "agent"},
	collDecisions: {"kind", "action", "control", "agent"},
}

// SearchView is a findings or decisions search (ADR-0028).
type SearchView struct {
	Collection, Query, View string
	Views                   []domain.View
	Table                   Table
	Limit                   int
	More                    string
	Facets                  []FacetGroup
	Exports                 []Link
	Configured              bool
	Error                   string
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

// Link is a labeled href.
type Link struct{ Label, Href string }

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
	req := Search{Collection: collection, Query: v.Query, View: v.View, Limit: v.Limit, Format: fmtCSV}
	t, err := s.Data.Search(r.Context(), req)
	if errors.Is(err, ErrNotConfigured) {
		v.Configured = false
		return v
	}
	if err != nil {
		v.Error = err.Error()
		return v
	}
	v.Table = t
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

func (s *Server) findings(r *http.Request, _ *Snapshot, _ user) any { return s.search(r, collFindings) }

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
	v := ActivityView{Agent: strings.TrimSpace(q.Get("agent")), Session: strings.TrimSpace(q.Get("session")), Since: q.Get("since"), Configured: true}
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
	b, ctype, err := s.Data.Export(r.Context(), Search{Collection: coll, Query: q.Get("q"), View: q.Get("view"), Format: format, Limit: MaxDownload})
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
