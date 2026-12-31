package console

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/ayege/cigua/adapters/present/activity"
	"github.com/ayege/cigua/core/domain"
)

// Respond pages beyond search: tool calls by tool, a record's detail, the
// global search box, and audit filters.

// ToolRow is one tool, server or agent with its tool-call outcomes.
type ToolRow struct {
	Name                     string
	Total, Blocked, Approval int
	Href                     string // its tool calls in the decision log
}

// ToolCallsView is the tool calls page (completion plan M3.3).
type ToolCallsView struct {
	Since                  string
	Ranges                 []Link
	Tools, Servers, Agents []ToolRow
	Classes, Controls      []FacetValue
	Untrusted, OffPlan     int // calls in sessions that read untrusted content; calls off the plan
	Total, Blocked         int
	Configured             bool
	Error                  string
}

// toolCallSince are the time ranges of the tool calls page.
var toolCallSince = []string{"1h", "24h", "7d", "30d"}

func (s *Server) toolCallsPage(r *http.Request, _ *Snapshot, _ user) any {
	since := r.URL.Query().Get(fieldSince)
	if !slices.Contains(toolCallSince, since) {
		since = "24h"
	}
	v := ToolCallsView{Since: since, Configured: true}
	for _, d := range toolCallSince {
		v.Ranges = append(v.Ranges, Link{Label: d, Href: "?since=" + d, Current: d == since})
	}
	base := "kind:tool_call since:" + since
	fields := []string{"tool", "server", "agent", fieldClass, "control", "action", "untrusted", "off_plan"}
	all, err := s.Data.Facets(r.Context(), Search{Collection: collDecisions, Query: base}, fields)
	if isNotConfigured(err) {
		v.Configured = false
		return v
	}
	if err != nil {
		v.Error = err.Error()
		return v
	}
	sub := map[string]map[string][]domain.FacetCount{}
	for _, a := range []string{"block", "require_approval"} {
		fs, err := s.Data.Facets(r.Context(), Search{Collection: collDecisions, Query: base + " action:" + a}, []string{"tool", "server", "agent"})
		if err == nil {
			sub[a] = fs
		}
	}
	rows := func(field string) []ToolRow {
		var out []ToolRow
		for _, c := range all[field] {
			row := ToolRow{Name: c.Value, Total: c.Count,
				Href: "/activity" + qset(url.Values{}, "q", base+" "+field+":"+quoteTerm(c.Value))}
			for _, b := range sub["block"][field] {
				if b.Value == c.Value {
					row.Blocked = b.Count
				}
			}
			for _, b := range sub["require_approval"][field] {
				if b.Value == c.Value {
					row.Approval = b.Count
				}
			}
			out = append(out, row)
		}
		sort.SliceStable(out, func(i, j int) bool { return out[i].Blocked > out[j].Blocked })
		return out
	}
	v.Tools, v.Servers, v.Agents = rows("tool"), rows("server"), rows("agent")
	facet := func(field string) []FacetValue {
		var out []FacetValue
		for _, c := range all[field] {
			out = append(out, FacetValue{Value: c.Value, Count: c.Count, Href: "/activity" + qset(url.Values{}, "q", base+" "+field+":"+quoteTerm(c.Value))})
		}
		return out
	}
	v.Classes, v.Controls = facet(fieldClass), facet("control")
	count := func(field, value string) int {
		for _, c := range all[field] {
			if c.Value == value {
				return c.Count
			}
		}
		return 0
	}
	v.Untrusted, v.OffPlan, v.Blocked = count("untrusted", "true"), count("off_plan", "true"), count("action", "block")
	for _, c := range all["action"] {
		v.Total += c.Count
	}
	return v
}

// RecordView is one finding or decision: its fields and its full JSON.
type RecordView struct {
	Collection, UID string
	Fields          [][2]string // name, value
	JSON            string
	Related         []Link
	Error           string
	Detection       string // findings: the detection id, for the feedback command
	Agent           string // the agent, for the quarantine command
	// Why is the record in plain sentences (activity.Explain): from the
	// full decision for decisions, from the columns for findings.
	Why activity.Explanation
}

// Heading is the page title.
func (v RecordView) Heading() string {
	if v.Collection == collDecisions {
		return "Decision " + short(v.UID, 24)
	}
	return "Finding " + short(v.UID, 24)
}

// recordColumns are the columns a record page shows, per collection.
var recordColumns = map[string][]string{
	collFindings: {keySeverity, "detection", fieldCategory, "action", "source", "owasp", "owasp_2026", "agentic", "atlas", "agent", "route",
		"tool", "server", "resource_kind", "resource", "location", "model", "score", "coverage", fieldRequest, "uid"},
	collDecisions: {"kind", "action", "control", "agent", fieldSession, "route", "tool", "server", fieldClass, "detection",
		"coverage", "untrusted", "off_plan", "tainted_arg", "off_allowlist", "grant", "approval", "args_digest", "actor", fieldDecidedBy, fieldRequest, "uid"},
}

// fieldDetection is the record column that holds the detection id.
const fieldDetection = "detection"

// uidPattern bounds record ids to safe query values.
var uidPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

func (s *Server) recordPage(collection string) func(*http.Request, *Snapshot, user) any {
	return func(r *http.Request, _ *Snapshot, _ user) any {
		v, missing := s.readRecord(r.Context(), collection, r.PathValue("uid"))
		if missing != "" {
			return notFound{missing}
		}
		return v
	}
}

// readRecord reads one record for its page or the side panel of a list.
// missing says why there is nothing to show (a bad id, no store, no such
// record); a store error is in v.Error instead.
func (s *Server) readRecord(ctx context.Context, collection, uid string) (v RecordView, missing string) {
	if !uidPattern.MatchString(uid) {
		return v, "That is not a record id."
	}
	v = RecordView{Collection: collection, UID: uid}
	q := "uid:" + uid
	t, err := s.Data.Search(ctx, Search{Collection: collection, Query: q, Columns: recordColumns[collection], Limit: 1, Format: fmtCSV})
	if isNotConfigured(err) {
		return v, "Records need the findings store."
	}
	if err != nil {
		v.Error = err.Error()
		return v, ""
	}
	if len(t.Rows) == 0 {
		return v, "No " + strings.TrimSuffix(collection, "s") + " has the id " + uid + "."
	}
	request := ""
	for i, h := range t.Header {
		if c := t.Rows[0][i]; c != "" {
			v.Fields = append(v.Fields, [2]string{h, c})
			switch h {
			case fieldRequest:
				request = c
			case fieldDetection:
				v.Detection = c
			case "agent":
				v.Agent = c
			}
		}
	}
	rec := map[string]any{}
	for _, f := range v.Fields {
		rec[f[0]] = f[1]
	}
	format := fmtJSON
	if collection == collFindings {
		format = fmtOCSF
	}
	if b, _, err := s.Data.Export(ctx, Search{Collection: collection, Query: q, Format: format, Limit: 1}); err == nil {
		var out bytes.Buffer
		if json.Indent(&out, bytes.TrimSpace(b), "", "  ") == nil {
			v.JSON = out.String()
		}
		// A decision's JSON is Decision's map: every flow fact, where the
		// columns hold a few.
		var full map[string]any
		if collection == collDecisions && json.Unmarshal(bytes.TrimSpace(b), &full) == nil {
			rec = full
		}
	}
	v.Why = activity.Explain(rec)
	if request != "" {
		rq := "request:" + quoteTerm(request)
		v.Related = append(v.Related, Link{Label: "Decisions of the same request", Href: "/activity" + qset(url.Values{}, "q", rq)},
			Link{Label: "Findings of the same request", Href: "/findings" + qset(url.Values{}, "q", rq)})
	}
	return v, ""
}

// columnsFor returns the columns to ask for: the saved view's or the
// defaults, plus uid so each row can open its record.
func (s *Server) columnsFor(collection, view string) []string {
	cols := activity.DefaultColumns[collection]
	for _, v := range s.Views {
		if v.Name == view && len(v.Columns) > 0 {
			cols = v.Columns
		}
	}
	if slices.Contains(cols, "uid") {
		return cols
	}
	return append(slices.Clone(cols), "uid")
}

var (
	detectionID = regexp.MustCompile(`(?i)^CG-[A-Z]+-\d{3}$`)
	advisoryID  = regexp.MustCompile(`(?i)^(GHSA|MAL|CVE|PYSEC|OSV)-`)
)

// globalSearch sends a search box entry to the page that answers it.
func (s *Server) globalSearch(w http.ResponseWriter, r *http.Request, _ user) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	target := s.searchTarget(r, q)
	http.Redirect(w, r, target, http.StatusSeeOther) // #nosec G710 -- targets are built from fixed paths
}

func (s *Server) searchTarget(r *http.Request, q string) string {
	switch {
	case q == "":
		return "/"
	case detectionID.MatchString(q):
		return "/detectors/" + strings.ToUpper(q)
	case advisoryID.MatchString(q):
		return "/intel" + qset(url.Values{}, "q", q)
	case strings.HasPrefix(q, "spiffe://"):
		return "/activity" + qset(url.Values{}, "agent", q)
	case strings.ContainsAny(q, ":<>~"):
		return "/findings" + qset(url.Values{}, "q", q)
	}
	// One object with this name: open it. Several: search findings, and the
	// page lists the objects, since picking one would hide the others.
	switch named := s.named(r.Context(), q); len(named) {
	case 0:
		return "/findings" + qset(url.Values{}, "q", quoteTerm(q)+" since:7d")
	case 1:
		return named[0].Href
	}
	return "/findings" + qset(url.Values{}, "q", quoteTerm(q)+" since:7d", "named", q)
}

// AuditView is the audit page with filters.
type AuditView struct {
	Log             AuditLog
	Entries         []domain.AuditEntry
	Pager           Pager
	Query           url.Values
	Actors, Actions []Option
	Configured      bool
	Error           string
}

// AuditLimit is how many newest entries the audit page reads.
const AuditLimit = 1000

// BuildAudit filters the newest entries by actor, action and text.
func BuildAudit(l AuditLog, q url.Values) AuditView {
	v := AuditView{Log: l, Query: q, Configured: true}
	var actors, actions []string
	var rows []domain.AuditEntry
	for _, e := range l.Entries {
		actors, actions = append(actors, e.Record.Actor), append(actions, e.Record.Action)
		detail := make([]string, 0, len(e.Record.Detail))
		for k, d := range e.Record.Detail {
			detail = append(detail, k+" "+d)
		}
		if match(q, "actor", e.Record.Actor) && match(q, "action", e.Record.Action) &&
			contains(q.Get("q"), append([]string{e.Record.Subject}, detail...)...) {
			rows = append(rows, e)
		}
	}
	v.Actors, v.Actions = options(q, "actor", actors...), options(q, "action", actions...)
	v.Entries, v.Pager = paginate(rows, q, PageSize)
	return v
}

func (s *Server) auditPage(r *http.Request, _ *Snapshot, _ user) any {
	a, err := s.Data.Audit(r.Context(), AuditLimit)
	if errors.Is(err, ErrNotConfigured) {
		return AuditView{}
	}
	v := BuildAudit(a, r.URL.Query())
	v.Error = errText(err)
	return v
}

// setupKeys are the sources the overview's setup checklist asks for.
var setupKeys = []string{"scanapi", "store", "metrics", "scorecards", pageIntel, pageCompliance, pageAudit}

// BuildSetup lists the sources still to connect, in setup order.
func BuildSetup(infos []SourceInfo) (missing []Source, connected, total int) {
	v := BuildSources(infos, nil)
	for _, k := range setupKeys {
		for _, src := range v.Sources {
			if src.Key != k {
				continue
			}
			total++
			if src.Configured {
				connected++
			} else {
				missing = append(missing, src)
			}
		}
	}
	return missing, connected, total
}
