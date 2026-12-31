package console

import (
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// Lists filter, sort and page on the server with plain GET parameters, so
// they work without JavaScript under the console's CSP (ADR-0025).

// PageSize is the number of rows per page.
const PageSize = 25

// Pager describes one page of a list.
type Pager struct {
	Page, Pages, Total, From, To int
	Prev, Next                   string // links; empty at the ends
}

// Option is one choice of a filter: its value, the word shown, how many rows
// have it (0: not counted) and whether it is selected.
type Option struct {
	Value, Label string
	Count        int
	Selected     bool
}

// paginate returns the rows of the page named by ?page= in q, or every row
// when the request is a download (?format=csv|json).
func paginate[T any](rows []T, q url.Values, size int) ([]T, Pager) {
	if exporting(q) {
		return rows, Pager{Page: 1, Pages: 1, Total: len(rows), From: min(1, len(rows)), To: len(rows)}
	}
	p := Pager{Total: len(rows), Pages: (len(rows) + size - 1) / size, Page: 1}
	if n, err := strconv.Atoi(q.Get("page")); err == nil && n > 1 {
		p.Page = n
	}
	if p.Pages == 0 {
		p.Pages = 1
	}
	if p.Page > p.Pages {
		p.Page = p.Pages
	}
	start := (p.Page - 1) * size
	end := min(start+size, len(rows))
	if start < end {
		p.From, p.To = start+1, end
	}
	if p.Page > 1 {
		p.Prev = qset(q, "page", strconv.Itoa(p.Page-1))
	}
	if p.Page < p.Pages {
		p.Next = qset(q, "page", strconv.Itoa(p.Page+1))
	}
	return rows[start:end], p
}

// rowAnchor is the fragment of a record's row in a list: a link that opens or
// closes the side panel ends in it, so the list stays at the row instead of
// starting again at the top.
func rowAnchor(uid string) string {
	if uid == "" {
		return ""
	}
	return "#at-" + url.PathEscape(uid)
}

// qset returns "?query" with the given key/value pairs replaced; an empty
// value removes the key. It never changes q.
func qset(q url.Values, kv ...string) string {
	v := url.Values{}
	for k, vs := range q {
		v[k] = append([]string(nil), vs...)
	}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] == "" {
			v.Del(kv[i])
		} else {
			v.Set(kv[i], kv[i+1])
		}
	}
	if len(v) == 0 {
		return "?"
	}
	return "?" + v.Encode()
}

// sortLink returns the link that sorts by key: ascending first, descending
// when it is already the ascending key. Sorting resets the page.
func sortLink(q url.Values, key string) string {
	dir := "asc"
	if q.Get("sort") == key && q.Get("dir") != "desc" {
		dir = "desc"
	}
	return qset(q, "sort", key, "dir", dir, "page", "")
}

// sortDir is "asc" or "desc" when the list is sorted by key, else "".
func sortDir(q url.Values, key string) string {
	if q.Get("sort") != key {
		return ""
	}
	if q.Get("dir") == "desc" {
		return "desc"
	}
	return "asc"
}

// Chip is an active filter and the link that removes it. Label names the
// filter in words ("Severity"), Value lists its values and Neg is true for
// "is not".
type Chip struct {
	Key, Label, Value, Href string
	Neg                     bool
}

// filterLabels name the URL keys of filters in words.
var filterLabels = map[string]string{
	"q": "Search", "kind": "Kind", keyResult: "Result", keySeverity: "Severity", "status": "Status", fieldCategory: "Category",
	"protocol": "Protocol", keyRisk: "Risks", keyState: "State", keyDefault: "Default action", "gate": "Gate", keyTrust: "Trust",
	"source": "Source", "suite": "Suite", "detector": "Detector", "actor": "Actor", fieldDecidedBy: labelDecidedBy, "action": "Action", fieldClass: "Tool class",
	"expires": "Expires", keyRegister: "Register", keyTier: "Risk tier", "agent": "Agent", "tool": "Tool", "server": "Server", "approver": labelDecidedBy, "by": "Muted by",
}

// chips lists the filters among keys that are set, each with a link that
// removes it (and resets paging).
func chips(q url.Values, keys ...string) []Chip {
	var out []Chip
	for _, k := range keys {
		vals, neg := filterSet(q, k)
		if k == "q" {
			vals, neg = nil, false
			if v := strings.TrimSpace(q.Get(k)); v != "" {
				vals = []string{v}
			}
		}
		if len(vals) == 0 {
			continue
		}
		label := filterLabels[k]
		if label == "" {
			label = upperFirst(k)
		}
		out = append(out, Chip{Key: k, Label: label, Value: strings.Join(vals, ", "), Neg: neg,
			Href: qset(q, k, "", "op."+k, "", "page", "", "fpage", "", "open", "")})
	}
	return out
}

// sortRows sorts rows by the ?sort= key using less functions per key; an
// unknown key keeps the default order.
func sortRows[T any](rows []T, q url.Values, less map[string]func(a, b T) bool) {
	f, ok := less[q.Get("sort")]
	if !ok {
		return
	}
	desc := q.Get("dir") == "desc"
	sort.SliceStable(rows, func(i, j int) bool {
		if desc {
			return f(rows[j], rows[i])
		}
		return f(rows[i], rows[j])
	})
}

// options builds a filter's choices from values, marking the selected ones.
// The first option, "All", clears the filter. A value given more than once
// is counted: its Count is how many times it was given.
func options(q url.Values, key string, values ...string) []Option {
	sel, _ := filterSet(q, key)
	out := []Option{{Value: "", Label: "All", Selected: len(sel) == 0}}
	idx := map[string]int{}
	for _, v := range values {
		if v == "" {
			continue
		}
		if i, ok := idx[v]; ok {
			out[i].Count++
			continue
		}
		idx[v] = len(out)
		out = append(out, Option{Value: v, Label: v, Count: 1, Selected: inFold(sel, v)})
	}
	sort.SliceStable(out[1:], func(i, j int) bool { return out[i+1].Value < out[j+1].Value })
	return out
}

func inFold(set []string, v string) bool {
	for _, s := range set {
		if strings.EqualFold(s, v) {
			return true
		}
	}
	return false
}

// contains reports whether any field contains needle, case-insensitively.
func contains(needle string, fields ...string) bool {
	if needle == "" {
		return true
	}
	needle = strings.ToLower(needle)
	for _, f := range fields {
		if strings.Contains(strings.ToLower(f), needle) {
			return true
		}
	}
	return false
}

// match reports whether the filter ?key= is unset or matches value: value
// is one of the filter's values, or none of them when it is negated
// (filterSet).
func match(q url.Values, key, value string) bool {
	set, neg := filterSet(q, key)
	if len(set) == 0 {
		return true
	}
	return inFold(set, value) != neg
}
