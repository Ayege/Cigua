package guard

import (
	"bytes"
	"encoding/json"
	"math/rand/v2"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// TestSSEFramingWHATWG (B203, S-AIS-2): the events sseEvents returns for
// streams written by hand, with the events written by hand from the WHATWG
// event-stream rules ("Server-sent events", HTML Living Standard, sections
// 9.2.5 and 9.2.6, last updated 2026-12-05, read 2026-12-07): a line ends
// at CRLF, LF or a bare CR; one
// leading BOM is skipped; only an empty line dispatches an event; the data
// lines of one event are joined with LF; one space after "data:" is
// dropped; a line "data" without a colon adds an empty data line; comments
// and other fields are ignored. Rows marked "guard" are where the guard
// reads more than a WHATWG client does, which only adds inspection: an
// event cut off at the end of the stream is still returned, and a JSON
// document that is complete starts a new event at the next data line.
func TestSSEFramingWHATWG(t *testing.T) {
	tests := []struct {
		name, stream string
		want         []string
	}{
		{"LF", "data: a\n\ndata: b\n\n", []string{"a", "b"}},
		{"CRLF", "data: a\r\n\r\ndata: b\r\n\r\n", []string{"a", "b"}},
		{"bare CR", "data: a\r\rdata: b\r\r", []string{"a", "b"}},
		{"mixed line ends", "data: a\r\ndata: b\n\rdata: c\r\r", []string{"a\nb", "c"}},
		{"CR then LF across an empty line", "data: a\n\r\ndata: b\n\n", []string{"a", "b"}},
		{"leading BOM", "\uFEFFdata: a\n\n", []string{"a"}},
		{"second BOM is part of the field name", "\uFEFF\uFEFFdata: a\n\n", nil},
		{"BOM after the start is data", "data: \uFEFFa\n\n", []string{"\uFEFFa"}},
		{"data lines joined with LF", "data: a\ndata: b\n\n", []string{"a\nb"}},
		{"one space dropped", "data:  a\n\n", []string{" a"}},
		{"no space", "data:a\n\n", []string{"a"}},
		{"empty data line", "data:\ndata: b\n\n", []string{"\nb"}},
		{"data without a colon", "data: a\ndata\ndata: b\n\n", []string{"a\n\nb"}},
		{"comments and other fields ignored", ": hi\nevent: x\nid: 1\nretry: 5\ndata: a\n\n", []string{"a"}},
		{"field name with a space is not data", "data : a\n\n", nil},
		{"upper-case field name is not data", "DATA: a\n\n", nil},
		{"a line of spaces does not end an event", "data: {\"x\":\n \ndata: \"y\"}\n\n", []string{"{\"x\":\n\"y\"}"}},
		{"a tab line does not end an event", "data: a\n\t\ndata: b\n\n", []string{"a\nb"}},
		{"no data, no event", "event: ping\n\n: keep-alive\n\n", nil},
		{"JSON over several lines", "data: {\ndata: \"a\": 1\ndata: }\n\n", []string{"{\n\"a\": 1\n}"}},
		{"guard: unterminated last event", "data: a", []string{"a"}},
		{"guard: complete JSON starts a new event", "data: {\"a\":1}\ndata: {\"b\":2}\n\n", []string{`{"a":1}`, `{"b":2}`}},
		{"guard: text does not split", "data: x\ndata: {}\n\n", []string{"x\n{}"}},
		{"guard: invalid JSON does not split", "data: {]\ndata: {}\n\n", []string{"{]\n{}"}},
	}
	for _, tt := range tests {
		var got []string
		for _, e := range sseEvents([]byte(tt.stream)) {
			got = append(got, string(e))
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: stream %q\n got %q\nwant %q", tt.name, tt.stream, got, tt.want)
		}
	}
}

// joinUntilJSON is the guard's extra rule (a data line after a complete
// JSON document starts a new event) written with json.Valid on the joined
// lines, over LF-framed streams. TestSSEDocMatchesJSONValid uses it to
// check sseDoc, the incremental scanner that avoids validating the joined
// lines for every line; the framing itself is TestSSEFramingWHATWG's.
func joinUntilJSON(body []byte) [][]byte {
	var events, cur [][]byte
	flush := func() {
		if len(cur) > 0 {
			events = append(events, bytes.Join(cur, []byte("\n")))
			cur = nil
		}
	}
	for _, line := range bytes.Split(body, []byte("\n")) {
		if len(line) == 0 {
			flush()
			continue
		}
		if !bytes.HasPrefix(line, []byte("data:")) {
			continue
		}
		data := bytes.TrimPrefix(line[5:], []byte(" "))
		if len(cur) > 0 && json.Valid(bytes.Join(cur, []byte("\n"))) {
			flush()
		}
		cur = append(cur, data)
	}
	flush()
	return events
}

func TestSSEDocMatchesJSONValid(t *testing.T) {
	cases := []string{
		"data: {\"a\":\"}\"}\ndata: {\"b\":\"\\\"{\"}\ndata: 3\n",
		"data: 1\ndata: 2\ndata:\ndata: \"x\"\ndata: true\n",
		"data:\ndata: {}\ndata:\ndata: {}\n",
		"data: {} x\ndata: {}\n", "data: \"a\ndata: b\"\n", "data: {\"a\ndata: \":1}\n",
		"data: [DONE]\ndata: {}\n",
	}
	// Random streams over an alphabet that exercises every scanner state.
	rng := rand.New(rand.NewPCG(1, 2))
	tokens := []string{"{", "}", "[", "]", `"`, `\`, `\"`, ":", ",", " ", "\t", "1", "a", `"k"`, "true", "{}", `{"a":1}`, "[1,2]", "\n", "\n", "\n\n"}
	for range 3000 {
		var b strings.Builder
		for range 1 + rng.IntN(6) {
			b.WriteString("data:")
			for range rng.IntN(7) {
				if tok := tokens[rng.IntN(len(tokens))]; strings.Contains(tok, "\n") {
					b.WriteString(tok + "data:")
				} else {
					b.WriteString(tok)
				}
			}
			b.WriteString("\n")
		}
		cases = append(cases, b.String())
	}
	for _, c := range cases {
		got, want := sseEvents([]byte(c)), joinUntilJSON([]byte(c))
		if !slices.EqualFunc(got, want, bytes.Equal) {
			t.Fatalf("stream %q\n got %q\nwant %q", c, got, want)
		}
	}
}

// Data lines that never form a JSON document must not be joined and
// validated again for every line: the work stays proportional to the body.
func TestSSEEventsWorkIsLinear(t *testing.T) {
	for name, line := range map[string]string{"text": "data:x\n", "open document": "data:[{\n", "closed and invalid": "data:{]\n"} {
		body := []byte(strings.Repeat(line, 20000))
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		events := sseEvents(body)
		runtime.ReadMemStats(&after)
		if len(events) != 1 {
			t.Fatalf("%s: %d events, want 1", name, len(events))
		}
		if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 64*uint64(len(body)) {
			t.Errorf("%s: %d bytes allocated for a %d byte stream", name, alloc, len(body))
		}
	}
}
