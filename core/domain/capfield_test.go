package domain

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// TestCapField (B174, S-LOG-1): expected values written by hand.
func TestCapField(t *testing.T) {
	r := "�" // the replacement character, 3 bytes
	tests := []struct {
		name, in, want string
	}{
		{"plain value unchanged", "spiffe://example.org/ns/a/sa/agent", "spiffe://example.org/ns/a/sa/agent"},
		{"empty", "", ""},
		{"line feed and carriage return", "gpt-4o\r\n2026-12-07 INFO forged line", "gpt-4o" + r + r + "2026-12-07 INFO forged line"},
		{"tab, NUL, ESC and DEL", "a\tb\x00c\x1bd\x7fe", "a" + r + "b" + r + "c" + r + "d" + r + "e"},
		{"C1 control (NEL)", "a\u0085b", "a" + r + "b"},
		{"line and paragraph separators", "a b c", "a" + r + "b" + r + "c"},
		{"invalid UTF-8", "a\xffb\xc3", "a" + r + "b" + r},
		{"other non-ASCII kept", "bücher-ü ✓", "bücher-ü ✓"},
		{"256 bytes kept", strings.Repeat("a", 256), strings.Repeat("a", 256)},
		{"257 bytes cut to 253 and an ellipsis", strings.Repeat("a", 257), strings.Repeat("a", 253) + "…"},
		{"cut on a rune boundary", strings.Repeat("a", 252) + "é" + strings.Repeat("b", 10), strings.Repeat("a", 252) + "…"},
		{"replacement counts toward the limit", strings.Repeat("\n", 100), strings.Repeat(r, 84) + "…"},
	}
	for _, tt := range tests {
		got := CapField(tt.in)
		if got != tt.want {
			t.Errorf("%s: CapField(%q) = %q, want %q", tt.name, tt.in, got, tt.want)
		}
		if len(got) > MaxFieldBytes || !utf8.ValidString(got) {
			t.Errorf("%s: %d bytes, valid UTF-8 %v", tt.name, len(got), utf8.ValidString(got))
		}
	}
	if got := CapFieldN("abcdefgh", 6); got != "abc…" {
		t.Errorf("CapFieldN(8 bytes, 6) = %q, want %q", got, "abc…")
	}
	if got := CapFieldN("abcdefgh", 2); got != "ab" {
		t.Errorf("CapFieldN with a limit below the ellipsis = %q, want %q", got, "ab")
	}
}

// TestCappedRecords: the record types that carry request values cap them
// (findings and decision events at their sinks, audit records before they
// are hashed).
func TestCappedRecords(t *testing.T) {
	long := strings.Repeat("x", 300) + "\nINFO forged"
	longText := strings.Repeat("y", 2000)
	f := Finding{Title: "t", Source: long, Message: longText, Resource: Resource{Kind: "content", Name: long, Location: long},
		Attributes: map[string]string{"model": long, "spiffe_id": "a\nb"}}.Capped()
	if len(f.Source) > MaxFieldBytes || len(f.Resource.Location) > MaxFieldBytes || len(f.Resource.Name) > MaxFieldBytes ||
		len(f.Attributes["model"]) > MaxFieldBytes || f.Attributes["spiffe_id"] != "a�b" || len(f.Message) > MaxTextBytes ||
		f.Title != "t" || f.Resource.Kind != "content" {
		t.Fatalf("finding not capped: %+v", f)
	}
	// Remediation and evidence are capped too (B533).
	r := Finding{Remediation: longText + longText, Evidence: longText}.Capped()
	if len(r.Remediation) > MaxTextBytes || len(r.Evidence) > MaxFieldBytes {
		t.Fatalf("remediation %d, evidence %d bytes", len(r.Remediation), len(r.Evidence))
	}
	e := DecisionEvent{Agent: long, Session: long, Route: long, RequestID: long, Server: long, Tool: long, Actor: long,
		Reasons: []string{longText, "ok"}, TaintedArgs: []string{long}, Destinations: []string{long}, OffAllowlist: []string{long},
		UnexplainedArgs: []string{long}, UnsourcedIDs: []string{long}, FlowHits: []string{longText}, Time: time.Unix(1, 0)}.Capped()
	for name, v := range map[string]string{"agent": e.Agent, "session": e.Session, "route": e.Route, "request": e.RequestID,
		"server": e.Server, "tool": e.Tool, "actor": e.Actor, "tainted": e.TaintedArgs[0], "dest": e.Destinations[0],
		"off": e.OffAllowlist[0], "unexplained": e.UnexplainedArgs[0], "unsourced": e.UnsourcedIDs[0]} {
		if len(v) > MaxFieldBytes || strings.Contains(v, "\n") {
			t.Errorf("event %s not capped: %d bytes", name, len(v))
		}
	}
	if len(e.Reasons[0]) > MaxTextBytes || e.Reasons[1] != "ok" || len(e.FlowHits[0]) > MaxTextBytes || !e.Time.Equal(time.Unix(1, 0)) {
		t.Fatalf("event reasons: %d %q %d", len(e.Reasons[0]), e.Reasons[1], len(e.FlowHits[0]))
	}
	a := AuditRecord{Actor: long, Action: "approve", Subject: long, Detail: map[string]string{"reason": longText, "until": "1h"}}.Capped()
	if len(a.Actor) > MaxFieldBytes || len(a.Subject) > MaxFieldBytes || len(a.Detail["reason"]) > MaxTextBytes || a.Detail["until"] != "1h" || a.Action != "approve" {
		t.Fatalf("audit record not capped: %+v", a)
	}
	// A finding message is text: a scanner's message has several lines, so
	// line feeds and tabs stay; other control characters do not.
	m := Finding{Message: "Package: libssl3\n\tFixed Version: 3.0.2\r\x1b[2J"}.Capped()
	if want := "Package: libssl3\n\tFixed Version: 3.0.2��[2J"; m.Message != want {
		t.Fatalf("finding message %q, want %q", m.Message, want)
	}
	// Capping copies: the caller's maps and slices are not changed.
	in := Finding{Attributes: map[string]string{"model": long}}
	_ = in.Capped()
	if in.Attributes["model"] != long {
		t.Fatal("Capped changed the caller's map")
	}
}
