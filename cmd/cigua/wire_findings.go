package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/findingstore"
	"github.com/ayege/cigua/adapters/present/activity"
	"github.com/ayege/cigua/adapters/present/ocsf"
	"github.com/ayege/cigua/adapters/present/sarif"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/internal/commalist"
)

func init() { registry = append(registry, findingsCommands) }

// Collection names, as the store, views and API use them.
const (
	collFindings  = "findings"
	collDecisions = "decisions"
)

func findingsCommands() []cli.Command {
	return []cli.Command{
		{Name: "findings", Summary: "search stored findings (local store or a guard/worker API): cigua findings 'severity>=high since:24h'", Run: runQuery(collFindings)},
		{Name: "decisions", Summary: "search recorded decisions: cigua decisions 'kind:tool_call control:flow agent:spiffe://acme/*'", Run: runQuery(collDecisions)},
	}
}

type queryFlags struct {
	store, api, view, format, columns, facets string
	limit                                     int
	fields                                    bool
}

// runQuery is one command for both collections: the query language, views
// and presenters are shared with the Scan API (ADR-0028).
func runQuery(collection string) func(context.Context, *cli.Env, []string) int {
	return func(ctx context.Context, env *cli.Env, args []string) int {
		fs := cli.Flags(env, collection)
		var f queryFlags
		fs.StringVar(&f.store, "store", env.Getenv("CIGUA_STORE_DIR"), "local store `DIR` (cigua-guard -store-dir)")
		fs.StringVar(&f.api, "api", env.Getenv("CIGUA_QUERY_API"), "guard or worker `URL` serving /v1/findings (key: CIGUA_QUERY_KEY)")
		fs.StringVar(&f.view, "view", "", "saved `VIEW` (catalog/views.yaml); the query narrows it")
		fs.StringVar(&f.format, "format", "table", "`FORMAT`: table|json|csv (findings also ocsf|sarif; decisions also explain: each decision and why, in sentences)")
		fs.StringVar(&f.columns, "columns", "", "comma-separated `COLUMNS` for table and csv")
		fs.StringVar(&f.facets, "facets", "", "count matches per value of these `FIELDS` instead of listing them")
		fs.IntVar(&f.limit, "limit", 100, "maximum records")
		fs.BoolVar(&f.fields, "fields", false, "list the queryable fields")
		pos, err := cli.Parse(fs, args)
		if err != nil {
			return 2
		}
		query := strings.Join(pos, " ")
		var out []byte
		switch {
		case f.fields:
			out = fieldsText(collection, env.Catalog)
		case f.api != "":
			out, err = remoteQuery(ctx, env, collection, query, f)
		case f.store != "":
			out, err = localQuery(ctx, env, collection, query, f)
		default:
			fmt.Fprintln(env.Err, "set --store DIR or --api URL (or CIGUA_STORE_DIR / CIGUA_QUERY_API)")
			return 2
		}
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 1
		}
		_, _ = env.Out.Write(out)
		return 0
	}
}

func fieldsText(collection string, cat *domain.Catalog) []byte {
	var b strings.Builder
	list := func(name, desc string, indexed bool) {
		mark := ""
		if indexed {
			mark = " (indexed)"
		}
		fmt.Fprintf(&b, "%-14s %s%s\n", name, desc, mark)
	}
	if collection == collFindings {
		for _, f := range app.FindingFields(cat).Fields() {
			list(f.Name, f.Desc, f.Indexed)
		}
	} else {
		for _, f := range app.DecisionFields().Fields() {
			list(f.Name, f.Desc, f.Indexed)
		}
	}
	b.WriteString("\nsince:24h until:2026-12-01 sort:time limit:N   \"free text\"   -negate   field>=value  field~contains  field:a,b\n")
	return []byte(b.String())
}

func withView(collection, view, query string) (string, []string, error) {
	if view == "" {
		return query, nil, nil
	}
	v, ok := catalog.View(view)
	if !ok || v.Collection != collection {
		return "", nil, fmt.Errorf("no %s view %q", collection, view)
	}
	return strings.TrimSpace(v.Query + " " + query), v.Columns, nil
}

func localQuery(ctx context.Context, env *cli.Env, collection, query string, f queryFlags) ([]byte, error) {
	st, err := findingstore.OpenReader(f.store, env.Catalog)
	if err != nil {
		return nil, err
	}
	defer func() { _ = st.Close() }()
	query, viewCols, err := withView(collection, f.view, query)
	if err != nil {
		return nil, err
	}
	cols := commalist.Split(f.columns)
	if len(cols) == 0 {
		cols = viewCols
	}
	if collection == collFindings {
		ff := app.FindingFields(env.Catalog)
		return queryLocal(ctx, ff, st.Findings, query, f, func(recs []domain.Finding) ([]byte, error) {
			b, _, err := activity.RenderFindings(ff, recs, f.format, cols,
				func(fs []domain.Finding) ([]byte, error) { return ocsf.MarshalLines(fs, env.Catalog, cliProduct(env)) },
				func(fs []domain.Finding) ([]byte, error) { return sarif.Render(fs, env.Catalog, env.Version) })
			return b, err
		})
	}
	df := app.DecisionFields()
	return queryLocal(ctx, df, st.Decisions, query, f, func(recs []domain.DecisionEvent) ([]byte, error) {
		b, _, err := activity.RenderDecisions(df, recs, f.format, cols)
		return b, err
	})
}

func queryLocal[T any](ctx context.Context, fs *app.FieldSet[T], st ports.RecordStore[T], query string, f queryFlags, render func([]T) ([]byte, error)) ([]byte, error) {
	q, err := fs.Parse(query, time.Now())
	if err != nil {
		return nil, err
	}
	if facets := commalist.Split(f.facets); len(facets) > 0 {
		counts, err := st.Facets(ctx, q, facets, app.DefaultFacetTop)
		if err != nil {
			return nil, err
		}
		// The bytes the Scan API writes (json.Encoder adds the newline).
		b, err := json.Marshal(activity.Facets(counts))
		return append(b, '\n'), err
	}
	if q.Limit == 0 {
		q.Limit = f.limit
	}
	var recs []T
	for len(recs) < q.Limit {
		page, err := st.Query(ctx, q)
		if err != nil {
			return nil, err
		}
		recs = append(recs, page.Items...)
		if page.Next == "" {
			break
		}
		q.Cursor = page.Next
	}
	if len(recs) > q.Limit {
		recs = recs[:q.Limit]
	}
	return render(recs)
}

// remoteQuery asks a guard or worker; it renders server side through the
// same presenters (GET /v1/export), so local and remote output are equal.
func remoteQuery(ctx context.Context, env *cli.Env, collection, query string, f queryFlags) ([]byte, error) {
	v := url.Values{"collection": {collection}, "q": {query}, "view": {f.view}, "format": {f.format}, "columns": {f.columns},
		"limit": {fmt.Sprint(f.limit)}}
	path := "/v1/export"
	if f.facets != "" {
		path = "/v1/facets"
		v.Set("fields", f.facets)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(f.api, "/")+path+"?"+v.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if k := env.Getenv("CIGUA_QUERY_KEY"); k != "" {
		req.Header.Set("Authorization", "Bearer "+k)
	}
	resp, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	return b, nil
}

func cliProduct(env *cli.Env) ocsf.Product {
	return ocsf.Product{Name: "Cigua", Vendor: "Cigua", Version: env.Version}
}
