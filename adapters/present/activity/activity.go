// Package activity presents query results: decision events as JSON, tables
// and CSV, and any record set as CSV over registry columns (ADR-0028,
// ADR-0029). The Scan API and the CLI both render through it.
package activity

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// Decision renders one decision event with snake_case keys (empty values
// omitted). It never contains argument values or content (ADR-0029).
func Decision(e domain.DecisionEvent) map[string]any {
	m := map[string]any{"id": e.ID, "time": e.Time.UTC().Format(time.RFC3339Nano), "kind": string(e.Kind), "action": e.Action.String()}
	put := func(k string, v any) {
		switch x := v.(type) {
		case string:
			if x == "" {
				return
			}
		case []string:
			if len(x) == 0 {
				return
			}
		case bool:
			if !x {
				return
			}
		}
		m[k] = v
	}
	put("control", e.Control)
	put("request_id", e.RequestID)
	put("session", e.Session)
	put("agent", e.Agent)
	put("route", e.Route)
	put("protocol", string(e.Protocol))
	put("direction", string(e.Direction))
	put("profile", e.Profile)
	put("decision_id", e.DecisionID)
	put("server", e.Server)
	put("tool", e.Tool)
	put("class", string(e.ToolClass))
	put("args_digest", e.ArgsDigest)
	put("flow_mode", e.FlowMode)
	put("provenance", e.Provenance)
	put("untrusted", e.Untrusted)
	put("tainted_name", e.TaintedName)
	put("tainted_args", e.TaintedArgs)
	put("destinations", e.Destinations)
	put("off_allowlist", e.OffAllowlist)
	put("flow_hits", e.FlowHits)
	put("flow_match", e.FlowMatch)
	put("unexplained_args", e.UnexplainedArgs)
	put("unsourced_ids", e.UnsourcedIDs)
	put("flow_saturated", e.FlowSaturated)
	put("no_session", e.NoSession)
	put("unknown_session", e.UnknownSession)
	put("session_source", string(e.SessionSource))
	put("parent_source", string(e.ParentSource))
	put("parent_agent", e.ParentAgent)
	put("parent_session", e.ParentSession)
	put("root_session", e.RootSession)
	put("untrusted_inputs", e.UntrustedInputs)
	put("provenance_error", e.ProvenanceError)
	put("a2a_delegated_by", e.A2ADelegatedBy)
	put("off_plan", e.OffPlan)
	put("grant", e.GrantID)
	put("approval", e.ApprovalID)
	ids := make([]string, len(e.Detections))
	for i, d := range e.Detections {
		ids[i] = string(d)
	}
	put("detections", ids)
	put("coverage", e.CoverageStatus)
	put("reasons", e.Reasons)
	put("actor", e.Actor)
	put("decided_by", e.DecidedBy)
	put("detector", e.Detector)
	if e.Kind == domain.KindShadowDisagreement {
		put("live_action", e.LiveAction.String())
	}
	return m
}

// Columns renders records as rows of registry columns (multi-valued fields
// joined with ";"), with a time column first.
func Columns[T any](fs *app.FieldSet[T], recs []T, cols []string) ([]string, [][]string, error) {
	fields := make([]app.Field[T], len(cols))
	for i, c := range cols {
		f, ok := fs.Lookup(c)
		if !ok {
			return nil, nil, fmt.Errorf("%w: unknown column %q for %s", ErrUsage, c, fs.Name)
		}
		fields[i] = f
	}
	header := append([]string{"time"}, cols...)
	rows := make([][]string, 0, len(recs))
	for _, r := range recs {
		row := []string{fs.Time(r).UTC().Format(time.RFC3339)}
		for _, f := range fields {
			row = append(row, strings.Join(f.Get(r), ";"))
		}
		rows = append(rows, row)
	}
	return header, rows, nil
}

// CSV writes records as CSV over registry columns.
func CSV[T any](w io.Writer, fs *app.FieldSet[T], recs []T, cols []string) error {
	header, rows, err := Columns(fs, recs, cols)
	if err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	_ = cw.Write(header)
	for _, r := range rows {
		_ = cw.Write(sanitizeCSV(r))
	}
	cw.Flush()
	return cw.Error()
}

// Table writes records as an aligned text table over registry columns.
func Table[T any](w io.Writer, fs *app.FieldSet[T], recs []T, cols []string) error {
	header, rows, err := Columns(fs, recs, cols)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, strings.ToUpper(strings.Join(header, "\t")))
	for _, r := range rows {
		fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	return tw.Flush()
}

// sanitizeCSV neutralizes spreadsheet formulas in values that come from
// traffic (CSV injection): a leading = + - @ is prefixed with a quote.
func sanitizeCSV(row []string) []string {
	out := make([]string, len(row))
	for i, v := range row {
		if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
			v = "'" + v
		}
		out[i] = v
	}
	return out
}

// DefaultColumns are used when a caller names none.
var DefaultColumns = map[string][]string{
	"findings":  {"severity", "detection", "action", "agent", "route", "tool", "source"},
	"decisions": {"kind", "action", "control", "agent", "session", "tool", "detection"},
}

// RenderFindings renders findings in one format: ocsf (or json) as OCSF
// JSON lines, sarif, csv or table over registry columns.
func RenderFindings(fs *app.FieldSet[domain.Finding], recs []domain.Finding, format string, cols []string, ocsfLines func([]domain.Finding) ([]byte, error), sarifDoc func([]domain.Finding) ([]byte, error)) ([]byte, string, error) {
	switch format {
	case "", "ocsf", "json":
		b, err := ocsfLines(recs)
		return b, "application/x-ndjson", err
	case "sarif":
		b, err := sarifDoc(recs)
		return b, "application/sarif+json", err
	}
	return renderColumns(fs, recs, format, cols)
}

// RenderDecisions renders decisions as json lines, csv, table or explain
// (each record and its Explanation in plain text).
func RenderDecisions(fs *app.FieldSet[domain.DecisionEvent], recs []domain.DecisionEvent, format string, cols []string) ([]byte, string, error) {
	if format == "explain" {
		return renderExplain(recs), "text/plain", nil
	}
	if format == "" || format == "json" {
		var buf strings.Builder
		for _, e := range recs {
			b, err := json.Marshal(Decision(e))
			if err != nil {
				return nil, "", err
			}
			buf.Write(append(b, '\n'))
		}
		return []byte(buf.String()), "application/x-ndjson", nil
	}
	return renderColumns(fs, recs, format, cols)
}

// facetCount is a facet count on the wire: lower-case keys, as every other
// reply has.
type facetCount struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

// Facets renders facet counts as the /v1/facets reply,
// {facets: {field: [{value, count}]}}, with [] for a field with no values.
// The Scan API and cigua --facets both render through it.
func Facets(in map[string][]domain.FacetCount) map[string]any {
	out := make(map[string][]facetCount, len(in))
	for field, counts := range in {
		cs := make([]facetCount, 0, len(counts))
		for _, c := range counts {
			cs = append(cs, facetCount(c))
		}
		out[field] = cs
	}
	return map[string]any{"facets": out}
}

// ErrUsage reports an unsupported output format or an unknown column.
var ErrUsage = errors.New("unsupported format or column")

func renderColumns[T any](fs *app.FieldSet[T], recs []T, format string, cols []string) ([]byte, string, error) {
	if len(cols) == 0 {
		cols = DefaultColumns[fs.Name]
	}
	var buf bytes.Buffer
	switch format {
	case "csv":
		err := CSV(&buf, fs, recs, cols)
		return buf.Bytes(), "text/csv", err
	case "table":
		err := Table(&buf, fs, recs, cols)
		return buf.Bytes(), "text/plain", err
	}
	return nil, "", fmt.Errorf("%w: format %q for %s", ErrUsage, format, fs.Name)
}

// Doer names who did a recorded change: the person an approver key named,
// with the key beside them, and otherwise the actor.
func Doer(actor, person string) string {
	switch {
	case person == "" || person == actor:
		return actor
	case actor == "":
		return person
	}
	return person + " via " + actor
}
