package consoledata

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/inbound/console"
	"github.com/ayege/cigua/adapters/present/activity"
)

// parseTable reads the store's CSV export. The server prefixes values that
// start with = + - @ with a quote to defuse spreadsheet formulas; HTML has
// no formulas, so the console shows the value as it was.
func parseTable(b []byte) (console.Table, error) {
	r := csv.NewReader(bytes.NewReader(b))
	r.FieldsPerRecord = -1
	recs, err := r.ReadAll()
	if err != nil {
		return console.Table{}, fmt.Errorf("search results: %w", err)
	}
	if len(recs) == 0 {
		return console.Table{}, nil
	}
	t := console.Table{Header: recs[0]}
	for _, rec := range recs[1:] {
		row := make([]string, len(rec))
		for i, v := range rec {
			if len(v) > 1 && v[0] == '\'' && strings.ContainsRune("=+-@\t\r", rune(v[1])) {
				v = v[1:]
			}
			if i == 0 {
				if ts, err := time.Parse(time.RFC3339, v); err == nil {
					v = ts.UTC().Format(console.TableTime)
				}
			}
			row[i] = v
		}
		t.Rows = append(t.Rows, row)
	}
	return t, nil
}

// activityItem converts one /v1/activity item (as the server's activity
// presenter renders it) to the console's model.
func activityItem(m map[string]any) console.ActivityItem {
	str := func(k string) string { v, _ := m[k].(string); return v }
	strs := func(k string) []string {
		var out []string
		if xs, ok := m[k].([]any); ok {
			for _, x := range xs {
				if s, ok := x.(string); ok {
					out = append(out, s)
				}
			}
		}
		return out
	}
	it := console.ActivityItem{Type: str("type"), Kind: str("kind"), Action: str("action"), Control: str("control"),
		Severity: str("severity"), Detection: str("detection"), Detections: strs("detections"), Server: str("server"),
		Tool: str("tool"), Session: str("session"), Request: str("request_id"), Message: str("message"),
		Reasons: strs("reasons"), Approval: str("approval"), Grant: str("grant"), Actor: activity.Doer(str("actor"), str("decided_by"))}
	it.Time, _ = time.Parse(time.RFC3339Nano, str("time"))
	if b, _ := m["untrusted"].(bool); b {
		it.Flags = append(it.Flags, "untrusted content")
	}
	if b, _ := m["off_plan"].(bool); b {
		it.Flags = append(it.Flags, "off plan")
	}
	for _, a := range strs("tainted_args") {
		it.Flags = append(it.Flags, "tainted:"+a)
	}
	for _, d := range strs("off_allowlist") {
		it.Flags = append(it.Flags, "off allowlist:"+d)
	}
	it.Explanation = activity.Explain(m)
	return it
}
