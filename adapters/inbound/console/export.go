package console

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Table exports: every list page can download what it shows, filtered but
// not paged, as CSV or JSON (?format=csv|json&table=NAME). The rows come
// from the same builder and filters as the page, so a download never shows
// more or less than the page would across all its pages. Records (findings,
// decisions) export through the findings store instead (/findings/export).

// ExportTable is one exportable table of a page.
type ExportTable struct {
	Name   string // ?table= value; also the file name suffix
	Header []string
	Rows   [][]string
}

// tabular is a page body that can export its tables; the first is the
// default.
type tabular interface{ Tables() []ExportTable }

// exporting reports whether the request asks for a download; list builders
// then return every filtered row (paginate does not page).
func exporting(q url.Values) bool {
	f := q.Get("format")
	return f == fmtCSV || f == fmtJSON
}

// writeExport writes the table the request names as a download. ok is false
// when the page has no such table.
func writeExport(w http.ResponseWriter, q url.Values, page string, body any, now time.Time) (ok bool) {
	tb, isTab := body.(tabular)
	if !isTab {
		return false
	}
	ts := tb.Tables()
	if len(ts) == 0 {
		return false
	}
	t := ts[0]
	if name := q.Get("table"); name != "" {
		found := false
		for _, x := range ts {
			if x.Name == name {
				t, found = x, true
			}
		}
		if !found {
			return false
		}
	}
	if len(t.Rows) > MaxDownload {
		t.Rows = t.Rows[:MaxDownload]
	}
	var buf bytes.Buffer
	ctype := "text/csv; charset=utf-8"
	if q.Get("format") == fmtJSON {
		ctype = "application/json"
		out := make([]map[string]string, 0, len(t.Rows))
		for _, r := range t.Rows {
			m := make(map[string]string, len(t.Header))
			for i, h := range t.Header {
				if i < len(r) {
					m[h] = r[i]
				}
			}
			out = append(out, m)
		}
		enc := json.NewEncoder(&buf)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
	} else {
		cw := csv.NewWriter(&buf)
		_ = cw.Write(t.Header)
		for _, r := range t.Rows {
			safe := make([]string, len(r))
			for i, c := range r {
				safe[i] = csvSafe(c)
			}
			_ = cw.Write(safe)
		}
		cw.Flush()
	}
	name := "cigua-" + page
	if t.Name != page {
		name += "-" + t.Name
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+"-"+now.UTC().Format("20060102")+"."+q.Get("format")+`"`)
	_, _ = buf.WriteTo(w)
	return true
}

// exportKeys are the query parameters a download link keeps: the filters
// and sort of the pages (and path-like ids of detail pages). Anything else
// in the URL is dropped, so a crafted link cannot put its own text into the
// page through the download links.
// A filter's several values (?k=a&k=b) and its "is not" (?op.k=not) are
// kept too, and the alerts page's tab, so the download is never wider than
// the page, nor its inverse.
var exportKeys = []string{"q", "action", fieldActor, "agent", keyApprover, keyBy, fieldCategory, fieldClass, keyDefault, "detector", "dir",
	keyExpires, keyFrom, "gate", "kind", "name", "ns", "protocol", keyResult, keyRisk, "server", fieldSession, keySeverity, fieldSince, "sort", "source",
	keyRegister, keyState, "status", "suite", keyTab, "tool", keyTier, keyTrust, keyView}

// exportHref is the download link of a table in format, with the page's
// filters.
func exportHref(q url.Values, table, format string) string {
	v := url.Values{}
	for _, k := range exportKeys {
		for _, x := range q[k] {
			if x != "" {
				v.Add(k, x)
			}
		}
		if q.Get("op."+k) == "not" {
			v.Set("op."+k, "not")
		}
	}
	v.Set("format", format)
	v.Set("table", table)
	return "?" + v.Encode()
}

// csvSafe neutralizes spreadsheet formulas (CSV injection): a cell that
// starts with = + - @ or a control character is prefixed with a quote, so
// asset names, tool names or advisory text from the cluster cannot run as a
// formula when the file is opened.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// Cell helpers.

func cellTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func cellBool(b bool) string { return strconv.FormatBool(b) }

func cellFloat(f float64) string { return strconv.FormatFloat(f, 'f', 4, 64) }

// cellRate is cellFloat for a rate: empty where nothing measured it.
func cellRate(f float64, unmeasured bool) string {
	if unmeasured {
		return ""
	}
	return cellFloat(f)
}

func cellList(xs []string) string { return strings.Join(xs, "; ") }
