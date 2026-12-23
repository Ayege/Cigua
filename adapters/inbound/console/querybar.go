package console

import (
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// QueryBar is the filter bar of the pages over the findings store
// (findings, activity): default views as tabs, a search box in the query
// language, a "+ Filter" menu from the store's facets, saved views, time
// presets and a custom range, the query's terms as removable chips and
// "N of M". The q parameter is its whole state, so every state is a URL.
type QueryBar struct {
	Path          string // the page, for links
	Noun, NounOne string // what the page lists: "findings", "finding"
	Placeholder   string // the search box's hint
	Query, View   string
	Tabs          []Link      // default views
	Saved         []Link      // saved views (catalog and --views-file)
	Terms         []TermChip  // the query's terms as removable chips
	ClearAll      string      // the query with only its time range
	Menu          []FacetMenu // + Filter: each field's values, to include or exclude
	Ranges        []Link      // time presets
	Custom        bool        // the time range is custom dates
	From, To      string      // the custom range, for the date inputs
	Total         int         // records matching the query (a facet's sum)
	Shown         int         // records on the page
	SaveYAML      string      // the current query as a views-file entry
	Keep          [][2]string // hidden fields of the page's forms
}

// Count is "50 of 1234 events", "3 findings" or "1 finding".
func (b QueryBar) Count() string {
	total := max(b.Total, b.Shown)
	noun := b.Noun
	if total == 1 && b.NounOne != "" {
		noun = b.NounOne
	}
	if b.Shown < total {
		return strconv.Itoa(b.Shown) + " of " + strconv.Itoa(total) + " " + noun
	}
	return strconv.Itoa(total) + " " + noun
}

// queryTab is a default view: a name and its query.
type queryTab struct{ name, query string }

// queryBar builds the bar for path. keep names the page's own parameters
// that its links carry (view, display choices); totalField is the facet
// whose counts add up to the matching records (every record has one value
// of it).
func (s *Server) queryBar(path string, sv SearchView, q url.Values, tabs []queryTab, keep []string, totalField string) QueryBar {
	b := QueryBar{Path: path, Query: sv.Query, View: sv.View, Ranges: slices.Clone(sv.Ranges)}
	base := url.Values{}
	for _, k := range keep {
		if v := q.Get(k); v != "" {
			base.Set(k, v)
			b.Keep = append(b.Keep, [2]string{k, v})
		}
	}
	link := func(query string) string { return path + qset(base, "q", query) }
	norm := normQuery(sv.Query)
	for _, t := range tabs {
		b.Tabs = append(b.Tabs, Link{Label: t.name, Href: path + qset(url.Values{}, "q", t.query),
			Current: sv.View == "" && norm == normQuery(t.query)})
	}
	for _, v := range sv.Views {
		b.Saved = append(b.Saved, Link{Label: v.Name, Href: path + qset(url.Values{}, "view", v.Name), Current: v.Name == sv.View})
	}
	terms, _ := app.SplitQuery(sv.Query)
	var timeTerms []app.QueryTerm
	for i, t := range terms {
		if t.Field == fieldSince || t.Field == fieldUntil {
			timeTerms = append(timeTerms, t)
			if strings.Contains(t.Value, "-") {
				b.Custom = true
				if t.Field == fieldSince {
					b.From = t.Value
				} else if d, err := time.Parse(time.DateOnly, t.Value); err == nil {
					b.To = d.AddDate(0, 0, -1).Format(time.DateOnly)
				}
			}
			continue
		}
		rest := slices.Delete(slices.Clone(terms), i, i+1)
		b.Terms = append(b.Terms, TermChip{Field: fieldLabel(t.Field), Op: opWords[t.Op], Value: termValue(t), Neg: t.Neg, Href: link(app.JoinQuery(rest))})
	}
	if len(timeTerms) == 0 && sv.View == "" {
		timeTerms = []app.QueryTerm{{Field: fieldSince, Op: domain.OpEq, Value: "24h"}}
	}
	b.ClearAll = link(app.JoinQuery(timeTerms))
	for i := range b.Ranges {
		b.Ranges[i].Href = link(withSince(sv.Query, b.Ranges[i].Label))
		b.Ranges[i].Current = b.Ranges[i].Current && !b.Custom
	}
	active := map[string]bool{}
	for _, t := range terms {
		if t.Op == domain.OpEq && t.Field != "" {
			active[t.Field+":"+t.Value] = true
		}
	}
	for _, g := range sv.Facets {
		m := FacetMenu{Field: g.Field, Label: fieldLabel(g.Field)}
		for _, v := range g.Values {
			term := g.Field + ":" + quoteTerm(v.Value)
			label, title := s.facetLabel(g.Field, v.Value)
			m.Values = append(m.Values, FacetChoice{Value: v.Value, Label: label, Title: title, Count: v.Count, Active: active[g.Field+":"+v.Value],
				Include: link(strings.TrimSpace(sv.Query + " " + term)), Exclude: link(strings.TrimSpace(sv.Query + " -" + term))})
			if g.Field == totalField {
				b.Total += v.Count
			}
		}
		b.Menu = append(b.Menu, m)
	}
	if sv.Query != "" {
		b.SaveYAML = "views:\n  - name: my-view\n    collection: " + sv.Collection + "\n    query: " + strconv.Quote(sv.Query) + "\n    description: What this view is for\n"
	}
	return b
}

// facetLabel names a facet value in the + Filter menu, with a longer
// title where the value is an id.
func (s *Server) facetLabel(field, value string) (label, title string) {
	switch field {
	case keySeverity:
		return sevLabel(value), ""
	case fieldAction:
		return verdictLabel(value), ""
	case fieldAgent:
		return agentName(value), value
	case fieldDetection:
		// The store keeps indexed values in lower case; catalog ids are upper case.
		id := strings.ToUpper(value)
		return id, s.findingTitle(id)
	case fieldOWASP, fieldOWASP2026, fieldAgentic, fieldATLAS:
		return strings.ToUpper(value), ""
	case fieldCategory:
		return kindLabel(value), ""
	case fieldCoverage:
		return statusLabel(value), ""
	case fieldKind:
		return eventLabel(value), ""
	case fieldControl:
		return controlLabel(value), ""
	}
	return value, ""
}
