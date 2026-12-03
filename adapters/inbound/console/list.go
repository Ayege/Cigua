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

// Option is one choice of a filter select.
type Option struct {
	Value, Label string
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

// Chip is an active filter and the link that removes it.
type Chip struct{ Key, Value, Href string }

// chips lists the filters among keys that are set, each with a link that
// removes it (and resets paging).
func chips(q url.Values, keys ...string) []Chip {
	var out []Chip
	for _, k := range keys {
		if v := q.Get(k); v != "" {
			out = append(out, Chip{Key: k, Value: v, Href: qset(q, k, "", "page", "", "fpage", "")})
		}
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

// options builds a select's choices from values, marking the current one.
func options(q url.Values, key string, values ...string) []Option {
	out := []Option{{Value: "", Label: "All", Selected: q.Get(key) == ""}}
	seen := map[string]bool{}
	for _, v := range values {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, Option{Value: v, Label: v, Selected: q.Get(key) == v})
	}
	sort.SliceStable(out[1:], func(i, j int) bool { return out[i+1].Value < out[j+1].Value })
	return out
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

// match reports whether the filter ?key= is empty or equals value.
func match(q url.Values, key, value string) bool {
	want := q.Get(key)
	return want == "" || strings.EqualFold(want, value)
}
