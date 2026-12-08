package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/present/activity"
	"github.com/ayege/cigua/adapters/present/ocsf"
	"github.com/ayege/cigua/adapters/present/sarif"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/internal/commalist"
)

// QueryAPI serves search over findings and decisions (ADR-0028, ADR-0029):
//
//	GET /v1/fields                     the field registries
//	GET /v1/views                      saved views
//	GET /v1/findings?q=&view=&limit=&cursor=
//	GET /v1/decisions?q=&view=&limit=&cursor=
//	GET /v1/facets?collection=&q=&fields=a,b&top=
//	GET /v1/export?collection=&q=&view=&format=ocsf|sarif|csv|json&columns=
//	GET /v1/activity?agent=&session=&since=   one agent's timeline
//
// With Alerts or Suppressions set it also serves alerting (alerts.go).
//
// Only query keys (CIGUA_QUERY_KEYS) and approver keys may call it:
// application keys, which agents hold, cannot read what is watched (T151).
type QueryAPI struct {
	Findings  ports.FindingStore
	Decisions ports.DecisionStore
	Catalog   *domain.Catalog
	Views     []domain.View
	Product   ocsf.Product
	Now       func() time.Time
	// Alerts and Suppressions are optional (ADR-0030).
	Alerts       *app.Alerts
	Suppressions *app.Suppressions
	// Feedback serves reported misses and false positives (ADR-0035).
	// Optional.
	Feedback *app.Feedback

	ff *app.FieldSet[domain.Finding]
	df *app.FieldSet[domain.DecisionEvent]
}

// keySession is the session parameter and JSON key.
const keySession = "session"

// MaxExport bounds one export (records).
const MaxExport = 100_000

func (q *QueryAPI) now() time.Time {
	if q.Now != nil {
		return q.Now()
	}
	return time.Now()
}

func (q *QueryAPI) register(rs *routes, wrap func(http.HandlerFunc) http.HandlerFunc) {
	q.ff, q.df = app.FindingFields(q.Catalog), app.DecisionFields()
	rs.add("GET /v1/fields", wrap(q.fields))
	rs.add("GET /v1/views", wrap(q.views))
	rs.add("GET /v1/findings", wrap(func(w http.ResponseWriter, r *http.Request) {
		serveQuery(w, r, q, q.ff, q.Findings, func(f domain.Finding) any { return ocsf.Event(f, q.Catalog, q.Product) })
	}))
	rs.add("GET /v1/decisions", wrap(func(w http.ResponseWriter, r *http.Request) {
		serveQuery(w, r, q, q.df, q.Decisions, func(e domain.DecisionEvent) any { return activity.Decision(e) })
	}))
	rs.add("GET /v1/facets", wrap(q.facets))
	rs.add("GET /v1/export", wrap(q.export))
	rs.add("GET /v1/activity", wrap(q.activity))
}

func fieldList[T any](fs *app.FieldSet[T]) []any {
	kinds := map[app.FieldKind]string{app.FieldText: "text", app.FieldSeverity: "severity", app.FieldAction: "action", app.FieldNumber: "number", app.FieldBool: "bool"}
	out := []any{}
	for _, f := range fs.Fields() {
		out = append(out, map[string]any{"name": f.Name, "description": f.Desc, "kind": kinds[f.Kind], "indexed": f.Indexed})
	}
	return out
}

func (q *QueryAPI) fields(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"findings": fieldList(q.ff), "decisions": fieldList(q.df)})
}

func (q *QueryAPI) views(w http.ResponseWriter, _ *http.Request) {
	out := []any{}
	for _, v := range q.Views {
		out = append(out, map[string]any{"name": v.Name, "collection": v.Collection, "query": v.Query, "columns": nonNil(v.Columns), "description": v.Description})
	}
	writeJSON(w, http.StatusOK, map[string]any{"views": out})
}

// resolve builds the query from ?view= and ?q= (the view's query first, the
// caller's terms narrow it) plus ?limit= and ?cursor=.
func resolve[T any](r *http.Request, q *QueryAPI, fs *app.FieldSet[T]) (domain.Query, domain.View, error) {
	text := r.URL.Query().Get("q")
	var view domain.View
	if name := r.URL.Query().Get("view"); name != "" {
		found := false
		for _, v := range q.Views {
			if v.Name == name {
				view, found = v, true
			}
		}
		if !found || view.Collection != fs.Name {
			return domain.Query{}, view, fmt.Errorf("%w: no %s view %q", app.ErrQuery, fs.Name, name)
		}
		text = strings.TrimSpace(view.Query + " " + text)
	}
	pq, err := fs.Parse(text, q.now())
	if err != nil {
		return pq, view, err
	}
	if l := r.URL.Query().Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n <= 0 || n > app.MaxQueryLimit {
			return pq, view, fmt.Errorf("%w: limit must be 1..%d", app.ErrQuery, app.MaxQueryLimit)
		}
		pq.Limit = n
	}
	pq.Cursor = r.URL.Query().Get("cursor")
	return pq, view, nil
}

func queryError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, app.ErrQuery):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
	case errors.Is(err, app.ErrTooBroad):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error()})
	default:
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
	}
}

func serveQuery[T any](w http.ResponseWriter, r *http.Request, q *QueryAPI, fs *app.FieldSet[T], st ports.RecordStore[T], render func(T) any) {
	if st == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"error": fs.Name + " are not stored here (no -store-dir)"})
		return
	}
	pq, _, err := resolve(r, q, fs)
	if err != nil {
		queryError(w, err)
		return
	}
	page, err := st.Query(r.Context(), pq)
	if err != nil {
		queryError(w, err)
		return
	}
	items := make([]any, 0, len(page.Items))
	for _, it := range page.Items {
		items = append(items, render(it))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "next": page.Next, "scanned": page.Scanned})
}

func (q *QueryAPI) facets(w http.ResponseWriter, r *http.Request) {
	fields := commalist.Split(r.URL.Query().Get("fields"))
	top, _ := strconv.Atoi(r.URL.Query().Get("top"))
	if top <= 0 {
		top = 10
	}
	var out map[string][]domain.FacetCount
	var err error
	switch r.URL.Query().Get("collection") {
	case "", "findings":
		out, err = facetsOf(r, q, q.ff, q.Findings, fields, top)
	case "decisions":
		out, err = facetsOf(r, q, q.df, q.Decisions, fields, top)
	default:
		err = fmt.Errorf("%w: collection must be findings or decisions", app.ErrQuery)
	}
	if err != nil {
		queryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"facets": facetsJSON(out)})
}

// facetJSON is a facet count on the wire: lower-case keys, as every other
// reply has (B131).
type facetJSON struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

// facetsJSON renders facet counts, with [] for a field with no values.
func facetsJSON(in map[string][]domain.FacetCount) map[string][]facetJSON {
	out := make(map[string][]facetJSON, len(in))
	for field, counts := range in {
		cs := make([]facetJSON, 0, len(counts))
		for _, c := range counts {
			cs = append(cs, facetJSON(c))
		}
		out[field] = cs
	}
	return out
}

func facetsOf[T any](r *http.Request, q *QueryAPI, fs *app.FieldSet[T], st ports.RecordStore[T], fields []string, top int) (map[string][]domain.FacetCount, error) {
	if st == nil {
		return nil, fmt.Errorf("%w: %s are not stored here", app.ErrQuery, fs.Name)
	}
	pq, _, err := resolve(r, q, fs)
	if err != nil {
		return nil, err
	}
	return st.Facets(r.Context(), pq, fields, top)
}

// collect pages through a query up to max records.
func collect[T any](ctx context.Context, st ports.RecordStore[T], pq domain.Query, max int) ([]T, error) {
	var out []T
	pq.Limit = app.MaxQueryLimit
	for {
		page, err := st.Query(ctx, pq)
		if err != nil {
			return nil, err
		}
		out = append(out, page.Items...)
		if page.Next == "" || len(out) >= max {
			if len(out) > max {
				out = out[:max]
			}
			return out, nil
		}
		pq.Cursor = page.Next
	}
}

func (q *QueryAPI) export(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	switch r.URL.Query().Get("collection") {
	case "", "findings":
		exportOf(w, r, q, q.ff, q.Findings, func(recs []domain.Finding, cols []string) ([]byte, string, error) {
			return activity.RenderFindings(q.ff, recs, format, cols,
				func(fs []domain.Finding) ([]byte, error) { return ocsf.MarshalLines(fs, q.Catalog, q.Product) },
				func(fs []domain.Finding) ([]byte, error) { return sarif.Render(fs, q.Catalog, q.Product.Version) })
		})
	case "decisions":
		exportOf(w, r, q, q.df, q.Decisions, func(recs []domain.DecisionEvent, cols []string) ([]byte, string, error) {
			return activity.RenderDecisions(q.df, recs, format, cols)
		})
	default:
		queryError(w, fmt.Errorf("%w: collection must be findings or decisions", app.ErrQuery))
	}
}

// exportOf writes every match (up to ?limit= or MaxExport) through render,
// with the columns from ?columns=, the view, or the defaults.
func exportOf[T any](w http.ResponseWriter, r *http.Request, q *QueryAPI, fs *app.FieldSet[T], st ports.RecordStore[T],
	render func([]T, []string) ([]byte, string, error)) {
	if st == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"error": fs.Name + " are not stored here"})
		return
	}
	pq, view, err := resolve(r, q, fs)
	if err != nil {
		queryError(w, err)
		return
	}
	max := MaxExport
	if pq.Limit > 0 {
		max = pq.Limit
	}
	recs, err := collect(r.Context(), st, pq, max)
	if err != nil {
		queryError(w, err)
		return
	}
	cols := commalist.Split(r.URL.Query().Get("columns"))
	if len(cols) == 0 {
		cols = view.Columns
	}
	b, ctype, err := render(recs, cols)
	if err != nil {
		if errors.Is(err, activity.ErrUsage) {
			err = fmt.Errorf("%w: %v", app.ErrQuery, err)
		}
		queryError(w, err)
		return
	}
	w.Header().Set("Content-Type", ctype)
	_, _ = w.Write(b)
}

// activity returns one agent's timeline (ADR-0029): its decisions, joined
// with the findings raised by the same requests, newest first.
func (q *QueryAPI) activity(w http.ResponseWriter, r *http.Request) {
	agent, session := r.URL.Query().Get("agent"), r.URL.Query().Get(keySession)
	if agent == "" || q.Decisions == nil {
		queryError(w, fmt.Errorf("%w: agent is required and decisions must be stored here", app.ErrQuery))
		return
	}
	terms := []string{"agent:" + quoteTerm(agent)}
	if session != "" {
		terms = append(terms, "session:"+quoteTerm(session))
	}
	since := r.URL.Query().Get("since")
	if since == "" {
		since = "24h"
	}
	terms = append(terms, "since:"+since)
	dq, err := q.df.Parse(strings.Join(terms, " "), q.now())
	if err != nil {
		queryError(w, err)
		return
	}
	decisions, err := collect(r.Context(), q.Decisions, dq, MaxExport)
	if err != nil {
		queryError(w, err)
		return
	}
	requests := map[string]bool{}
	type item struct {
		at time.Time
		v  map[string]any
	}
	var items []item
	for _, d := range decisions {
		if d.RequestID != "" {
			requests[d.RequestID] = true
		}
		m := activity.Decision(d)
		m["type"] = "decision"
		items = append(items, item{d.Time, m})
	}
	if q.Findings != nil && len(requests) > 0 {
		fq := domain.Query{Since: dq.Since, Filters: []domain.Filter{{Field: "agent", Op: domain.OpEq, Values: []string{strings.ToLower(agent)}}}}
		findings, err := collect(r.Context(), q.Findings, fq, MaxExport)
		if err != nil {
			queryError(w, err)
			return
		}
		for _, f := range findings {
			if requests[f.Attributes["request_id"]] {
				items = append(items, item{f.Time, map[string]any{"type": "finding", "time": f.Time.UTC().Format(time.RFC3339Nano),
					"detection": string(f.DetectionID), "severity": f.Severity.String(), "action": f.Action.String(),
					"request_id": f.Attributes["request_id"], "message": f.Message, "id": f.ID}})
			}
		}
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].at.After(items[j].at) })
	out := make([]any, len(items))
	for i, it := range items {
		out[i] = it.v
	}
	writeJSON(w, http.StatusOK, map[string]any{"agent": agent, keySession: session, "items": out})
}

func quoteTerm(v string) string {
	if strings.ContainsAny(v, " \t\"") {
		return `"` + strings.ReplaceAll(v, `"`, "") + `"`
	}
	return v
}
