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

// sseEventsByDefinition is the rule sseEvents implements, written the plain
// way: the data lines of one event are joined with "\n"; a blank line ends
// the event, and so does a new data line once the lines so far are one JSON
// document. It validates the joined lines again for every line.
func sseEventsByDefinition(body []byte) [][]byte {
	var events, cur [][]byte
	flush := func() {
		if len(cur) > 0 {
			events = append(events, bytes.Join(cur, []byte("\n")))
			cur = nil
		}
	}
	for _, line := range bytes.Split(body, []byte("\n")) {
		line = bytes.TrimRight(line, "\r")
		if len(bytes.TrimSpace(line)) == 0 {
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

func TestSSEEventsSplitsAsDefined(t *testing.T) {
	cases := []string{
		"data: {\"a\":1}\n\ndata: {\"b\":2}\n\n",
		"data: {\"a\":1}\ndata: {\"b\":2}\n",             // two documents, no blank line
		"data: {\ndata: \"a\": [1,\ndata: 2]\ndata: }\n", // one document over four lines
		"data: {\"a\":\"}\"}\ndata: {\"b\":\"\\\"{\"}\ndata: 3\n",
		"data: 1\ndata: 2\ndata:\ndata: \"x\"\ndata: true\n",
		"data:\ndata: {}\ndata:\ndata: {}\n",
		"data: {} x\ndata: {}\n", "data: {]\ndata: {}\n", "data: \"a\ndata: b\"\n", "data: {\"a\ndata: \":1}\n",
		"data: [DONE]\ndata: {}\n", "data: x\ndata: {}\n\ndata: {}\r\n\r\ndata: [1]\r\ndata: [2]\r\n",
		"event: ping\ndata: {\"a\":\ndata: 1}\nid: 7\ndata: {}\n: comment\n\n",
	}
	// Random streams over an alphabet that exercises every scanner state.
	rng := rand.New(rand.NewPCG(1, 2))
	tokens := []string{"{", "}", "[", "]", `"`, `\`, `\"`, ":", ",", " ", "1", "a", `"k"`, "true", "{}", `{"a":1}`, "[1,2]", "\n", "\n", "\n\n", "\r\n"}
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
		got, want := sseEvents([]byte(c)), sseEventsByDefinition([]byte(c))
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
