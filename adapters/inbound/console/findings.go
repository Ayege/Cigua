package console

import (
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// FindingsPage is the findings list (ADR-0052): one question, "which
// findings need me, and what happened?". The store query stays the single
// source of filter state: chips, the + Filter menu, view tabs and time
// presets all read and write the q parameter, so every state is a URL.
type FindingsPage struct {
	SearchView
	Tabs       []Link      // default views
	Saved      []Link      // saved views (catalog and --views-file)
	Terms      []TermChip  // the query's terms as removable chips
	ClearAll   string      // the query with only its time range
	Menu       []FacetMenu // + Filter: each field's values, to include or exclude
	Custom     bool        // the time range is custom dates
	From, To   string      // the custom range, for the date inputs
	Rows       []FindingRow
	Groups     []FindingGroup // Rows grouped by ?group=; one unnamed group when not grouped
	Group      string
	GroupOpts  []Option
	Cols       []ColumnOpt // optional columns and whether each is shown
	Show       map[string]bool
	Compact    bool
	Total      int // findings matching the query (the severity facet's sum)
	Open       *RecordView
	OpenTitle  string
	OpenSev    string
	OpenAction string
	Closed     string      // the page without the side panel
	Missing    string      // the side panel's record is gone
	SaveYAML   string      // the current query as a views-file entry
	Suppress   string      // the command that suppresses alerts for the current query
	Keep       [][2]string // hidden fields of the page's forms: view and display choices
}

// ColCount is the number of table columns shown, for group headings.
func (p FindingsPage) ColCount() int {
	n := 2
	for _, c := range p.Cols {
		if c.On {
			n++
		}
	}
	return n
}

// TermChip is one query term shown as a chip; Href is the query without it.
type TermChip struct {
	Field, Op, Value, Href string
	Neg                    bool
}

// FacetMenu is one field of the + Filter menu.
type FacetMenu struct {
	Field, Label string
	Values       []FacetChoice
}

// FacetChoice is one value: the links that add field:value or -field:value.
type FacetChoice struct {
	Value, Label, Title string
	Count               int
	Include, Exclude    string
	Active              bool
}

// FindingRow is one finding on a single line.
type FindingRow struct {
	UID, Open                            string
	Severity, Detection, Title, Category string
	Asset, AssetFull, Agent, Action      string
	Source, Age, Stamp                   string
	Current                              bool
}

// FindingGroup is a run of rows under one heading.
type FindingGroup struct {
	Label string
	Rows  []FindingRow
}

// ColumnOpt is an optional column of the findings table.
type ColumnOpt struct {
	Key, Label string
	On         bool
}

// findingCols are the optional columns, in order; severity and the finding
// are always shown. Four at most, so the table stays at six columns.
// Column and grouping keys of the findings table.
const (
	colAsset   = "asset"
	colVerdict = "verdict"
)

var findingCols = []ColumnOpt{{Key: colAsset, Label: "Asset"}, {Key: colVerdict, Label: "Verdict"}, {Key: "source", Label: "Source"}, {Key: "age", Label: "Age"}}

// defaultFindingCols are shown when ?cols= is not set.
var defaultFindingCols = []string{colAsset, colVerdict, "age"}

// findingTabs are the findings page's default views.
var findingTabs = []struct{ name, query string }{
	{"Last 24 hours", "since:24h"},
	{"Critical and high", "severity>=high since:7d"},
	{"Blocked", "action:block since:7d"},
	{"From red teaming", "source:redteam since:30d"},
}

// fieldLabels name query fields in the filter bar.
var fieldLabels = map[string]string{
	keySeverity: "Severity", fieldDetection: "Detection", fieldCategory: "Category", "action": "Verdict", fieldControl: "Decided by",
	fieldCoverage: "Detector quality", "agent": "Agent", "route": "Route", "tool": "Tool", "server": "Server", "source": "Source",
	"owasp": "OWASP LLM 2025", "owasp_2026": "OWASP LLM 2026", "agentic": "OWASP Agentic", "atlas": "MITRE ATLAS",
	"resource_kind": "Resource kind", "resource": "Resource", "model": "Model", fieldRequest: "Request", "uid": "Finding id", "": "Text",
}

// fieldLabel names a query field, or the field itself when unnamed.
func fieldLabel(f string) string {
	if l, ok := fieldLabels[f]; ok {
		return l
	}
	return upperFirst(strings.ReplaceAll(f, "_", " "))
}

// opWords say an operator in the chip.
var opWords = map[domain.Op]string{domain.OpEq: "is", domain.OpNe: "is not", domain.OpGe: "at least", domain.OpGt: "above",
	domain.OpLe: "at most", domain.OpLt: "below", domain.OpContains: "contains"}

func (s *Server) findings(r *http.Request, _ *Snapshot, _ user) any {
	q := r.URL.Query()
	// The Display form sends each shown column as col=; keep them as one
	// cols= so links carry them (an empty choice is "none").
	if q.Get("display") == "1" {
		cols := strings.Join(q["col"], ",")
		if cols == "" {
			cols = "none"
		}
		q.Set("cols", cols)
		q.Del("col")
		q.Del("display")
		r.URL.RawQuery = q.Encode()
	}
	from, to := q.Get("from"), q.Get("to")
	if from != "" || to != "" {
		base := q.Get("q")
		if base == "" && q.Get("view") == "" {
			base = "since:24h"
		}
		q.Set("q", withRange(base, from, to))
		q.Del("from")
		q.Del("to")
		r.URL.RawQuery = q.Encode()
	}
	p := s.buildFindings(r, s.search(r, collFindings))
	if uid := q.Get("open"); uid != "" && p.Configured {
		v, missing := s.readRecord(r.Context(), collFindings, uid)
		if missing != "" {
			p.Missing = missing
		} else {
			p.Open = &v
			for _, f := range v.Fields {
				switch f[0] {
				case keySeverity:
					p.OpenSev = f[1]
				case "action":
					p.OpenAction = f[1]
				}
			}
			p.OpenTitle = s.findingTitle(v.Detection)
		}
	}
	return p
}

// withRange replaces the query's time terms with custom dates (2006-01-02);
// the end date is included. A date that does not parse is left out.
func withRange(query, from, to string) string {
	terms, err := app.SplitQuery(query)
	if err != nil {
		return query
	}
	kept := slices.DeleteFunc(terms, func(t app.QueryTerm) bool { return t.Field == fieldSince || t.Field == fieldUntil })
	if d, err := time.Parse(time.DateOnly, from); err == nil {
		kept = append(kept, app.QueryTerm{Field: fieldSince, Op: domain.OpEq, Value: d.Format(time.DateOnly)})
	}
	if d, err := time.Parse(time.DateOnly, to); err == nil {
		kept = append(kept, app.QueryTerm{Field: fieldUntil, Op: domain.OpEq, Value: d.AddDate(0, 0, 1).Format(time.DateOnly)})
	}
	return app.JoinQuery(kept)
}

// findingTitle names a detection id from the catalog.
func (s *Server) findingTitle(id string) string {
	if e, ok := s.Catalog.Lookup(domain.DetectionID(id)); ok && e.Title != "" {
		return e.Title
	}
	if id != "" {
		return id
	}
	return "Finding"
}

func (s *Server) buildFindings(r *http.Request, sv SearchView) FindingsPage {
	q := r.URL.Query()
	p := FindingsPage{SearchView: sv, Group: q.Get("group"), Compact: q.Get("density") == "compact", Show: map[string]bool{}}
	// The page's own links drop the panel, the paging and the custom dates.
	base := url.Values{}
	for _, k := range []string{"view", "cols", "density", "group"} {
		if v := q.Get(k); v != "" {
			base.Set(k, v)
		}
	}
	for _, k := range []string{"view", "cols", "density", "group"} {
		if v := base.Get(k); v != "" {
			p.Keep = append(p.Keep, [2]string{k, v})
		}
	}
	link := func(query string) string { return "/findings" + qset(base, "q", query) }
	norm := normQuery(sv.Query)
	for _, t := range findingTabs {
		p.Tabs = append(p.Tabs, Link{Label: t.name, Href: "/findings" + qset(url.Values{}, "q", t.query),
			Current: sv.View == "" && norm == normQuery(t.query)})
	}
	for _, v := range sv.Views {
		p.Saved = append(p.Saved, Link{Label: v.Name, Href: "/findings" + qset(url.Values{}, "view", v.Name), Current: v.Name == sv.View})
	}
	terms, _ := app.SplitQuery(sv.Query)
	var timeTerms []app.QueryTerm
	for i, t := range terms {
		if t.Field == fieldSince || t.Field == fieldUntil {
			timeTerms = append(timeTerms, t)
			if strings.Contains(t.Value, "-") {
				p.Custom = true
				if t.Field == fieldSince {
					p.From = t.Value
				} else if d, err := time.Parse(time.DateOnly, t.Value); err == nil {
					p.To = d.AddDate(0, 0, -1).Format(time.DateOnly)
				}
			}
			continue
		}
		rest := slices.Delete(slices.Clone(terms), i, i+1)
		p.Terms = append(p.Terms, TermChip{Field: fieldLabel(t.Field), Op: opWords[t.Op], Value: termValue(t), Neg: t.Neg, Href: link(app.JoinQuery(rest))})
	}
	if len(timeTerms) == 0 && sv.View == "" {
		timeTerms = []app.QueryTerm{{Field: fieldSince, Op: domain.OpEq, Value: "24h"}}
	}
	p.ClearAll = link(app.JoinQuery(timeTerms))
	if p.Custom {
		for i := range p.Ranges {
			p.Ranges[i].Current = false
		}
	}
	for i := range p.Ranges {
		p.Ranges[i].Href = link(withSince(sv.Query, p.Ranges[i].Label))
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
			label, title := v.Value, ""
			switch g.Field {
			case keySeverity:
				label = sevLabel(v.Value)
			case "action":
				label = verdictLabel(v.Value)
			case "agent":
				label, title = agentName(v.Value), v.Value
			case fieldDetection:
				title = s.findingTitle(v.Value)
			}
			m.Values = append(m.Values, FacetChoice{Value: v.Value, Label: label, Title: title, Count: v.Count, Active: active[g.Field+":"+v.Value],
				Include: link(strings.TrimSpace(sv.Query + " " + term)), Exclude: link(strings.TrimSpace(sv.Query + " -" + term))})
			if g.Field == keySeverity {
				p.Total += v.Count
			}
		}
		p.Menu = append(p.Menu, m)
	}
	// Columns: ?cols= names the optional columns shown.
	shown := defaultFindingCols
	if c := q.Get("cols"); c != "" {
		shown = strings.Split(c, ",")
	}
	for _, c := range findingCols {
		c.On = slices.Contains(shown, c.Key)
		p.Show[c.Key] = c.On
		p.Cols = append(p.Cols, c)
	}
	p.GroupOpts = []Option{{Value: "", Label: "None"}, {Value: keySeverity, Label: "Severity"}, {Value: fieldDetection, Label: "Detection"},
		{Value: colAsset, Label: "Asset"}, {Value: colVerdict, Label: "Verdict"}}
	for i := range p.GroupOpts {
		p.GroupOpts[i].Selected = p.GroupOpts[i].Value == p.Group
	}
	p.Rows = s.findingRows(sv, q, base, time.Now())
	p.Groups = groupFindings(p.Rows, p.Group)
	p.Closed = "/findings" + qset(q, "open", "")
	if sv.Query != "" {
		p.SaveYAML = "views:\n  - name: my-view\n    collection: findings\n    query: " + strconv.Quote(sv.Query) + "\n    description: What this view is for\n"
		if m := stripTime(sv.Query); m != "" {
			p.Suppress = "cigua suppressions add --reason \"why these are expected\" --ttl 7d " + shellArg(m, "QUERY")
		}
	}
	return p
}

// normQuery orders a query's terms so equal filters compare equal.
func normQuery(q string) string {
	terms, err := app.SplitQuery(q)
	if err != nil {
		return q
	}
	out := make([]string, len(terms))
	for i, t := range terms {
		out[i] = t.String()
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

// stripTime drops the time terms: a suppression matches new records.
func stripTime(q string) string {
	terms, err := app.SplitQuery(q)
	if err != nil {
		return q
	}
	return app.JoinQuery(slices.DeleteFunc(terms, func(t app.QueryTerm) bool { return t.Field == fieldSince || t.Field == fieldUntil }))
}

// termValue is a term's value in words.
func termValue(t app.QueryTerm) string {
	switch t.Field {
	case keySeverity:
		return sevLabel(t.Value)
	case "action":
		vs := strings.Split(t.Value, ",")
		for i, v := range vs {
			vs[i] = verdictLabel(v)
		}
		return strings.Join(vs, ", ")
	case "agent":
		return agentName(t.Value)
	}
	return t.Value
}

// findingRows turns the store's table into single-line rows.
func (s *Server) findingRows(sv SearchView, q, base url.Values, now time.Time) []FindingRow {
	col := map[string]int{}
	for i, h := range sv.Table.Header {
		col[h] = i
	}
	get := func(row []string, k string) string {
		if i, ok := col[k]; ok && i < len(row) {
			return row[i]
		}
		return ""
	}
	open := q.Get("open")
	rows := make([]FindingRow, 0, len(sv.Table.Rows))
	for _, row := range sv.Table.Rows {
		f := FindingRow{UID: get(row, "uid"), Severity: get(row, keySeverity), Detection: get(row, fieldDetection), Category: get(row, fieldCategory),
			Agent: get(row, "agent"), Action: get(row, "action"), Source: get(row, "source")}
		f.Title = s.findingTitle(f.Detection)
		switch tool, route := get(row, "tool"), get(row, "route"); {
		case tool != "":
			f.Asset, f.AssetFull = tool, "tool "+tool
			if srv := get(row, "server"); srv != "" {
				f.Asset, f.AssetFull = srv+"/"+tool, "tool "+tool+" on "+srv
			}
		case route != "":
			f.Asset, f.AssetFull = route, "route "+route
		case f.Agent != "":
			f.Asset, f.AssetFull = agentName(f.Agent), f.Agent
		default:
			f.Asset, f.AssetFull = get(row, "resource"), get(row, "location")
		}
		for _, layout := range []string{TableTime, time.RFC3339} {
			if t, err := time.Parse(layout, get(row, "time")); err == nil {
				f.Age, f.Stamp = ago(now.Sub(t)), t.UTC().Format("2006-01-02 15:04:05 UTC")
				break
			}
		}
		if f.UID != "" {
			f.Open = "/findings" + qset(withQuery(base, q), "open", f.UID)
			f.Current = f.UID == open
		}
		rows = append(rows, f)
	}
	return rows
}

// withQuery adds the current query (and limit) to the page's base links.
func withQuery(base, q url.Values) url.Values {
	v := url.Values{}
	for k, vs := range base {
		v[k] = vs
	}
	for _, k := range []string{"q", "limit"} {
		if x := q.Get(k); x != "" {
			v.Set(k, x)
		}
	}
	return v
}

// groupFindings groups rows by a column, keeping first-seen order (or
// severity order for severity).
func groupFindings(rows []FindingRow, by string) []FindingGroup {
	key := map[string]func(FindingRow) string{
		keySeverity:    func(f FindingRow) string { return sevLabel(f.Severity) },
		fieldDetection: func(f FindingRow) string { return f.Title },
		colAsset:       func(f FindingRow) string { return f.Asset },
		colVerdict:     func(f FindingRow) string { return verdictLabel(f.Action) },
	}[by]
	if key == nil {
		return []FindingGroup{{Rows: rows}}
	}
	idx := map[string]int{}
	var out []FindingGroup
	for _, f := range rows {
		k := key(f)
		if k == "" {
			k = "None"
		}
		i, ok := idx[k]
		if !ok {
			i = len(out)
			idx[k] = i
			out = append(out, FindingGroup{Label: k})
		}
		out[i].Rows = append(out[i].Rows, f)
	}
	if by == keySeverity {
		sort.SliceStable(out, func(i, j int) bool {
			return sevRank[sevKey(out[i].Label)] > sevRank[sevKey(out[j].Label)]
		})
	}
	return out
}
