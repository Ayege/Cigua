package detector

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
)

// sqli fires CRS on its own (TestCRS).
const sqli = "SELECT * FROM t WHERE a='' OR '1'='1'"

// jsonArray builds a JSON array of n string leaves whose last leaf is last.
func jsonArray(n int, last string) []byte {
	var b strings.Builder
	b.WriteString("[")
	for i := 0; i < n-1; i++ {
		fmt.Fprintf(&b, "%q,", fmt.Sprintf("value %d", i))
	}
	fmt.Fprintf(&b, "%q]", last)
	return []byte(b.String())
}

// B200 (S-PLG-7): Coraza keeps at most SecArgumentsLimit arguments and drops
// the rest without a word. A payload past the limit must not come back clean:
// at the limit it is inspected, one leaf over it the call fails, so the
// guard applies the route's failure mode.
func TestArgumentsLimit(t *testing.T) {
	if ArgumentsLimit != 1000 {
		t.Fatalf("ArgumentsLimit = %d, want 1000 (Coraza's recommended SecArgumentsLimit)", ArgumentsLimit)
	}
	s, err := New(1)
	if err != nil {
		t.Fatal(err)
	}
	// Exactly 1,000 leaves, the injection last: every leaf is inspected.
	r, err := s.Detect(context.Background(), &pluginv1.DetectRequest{Content: jsonArray(1000, sqli), Direction: pluginv1.Direction_DIRECTION_TOOL_CALL})
	if err != nil {
		t.Fatalf("1000 leaves: %v", err)
	}
	if len(r.GetDetections()) == 0 || r.GetDetections()[0].GetDetectionId() != "CG-SQL-001" {
		t.Fatalf("1000 leaves, injection in the last one: got %v, want CG-SQL-001", r.GetDetections())
	}
	// 1,001 leaves: the last would be dropped, so nothing is reported clean.
	for _, body := range [][]byte{jsonArray(1001, sqli), jsonArray(1001, "benign")} {
		r, err = s.Detect(context.Background(), &pluginv1.DetectRequest{Content: body, Direction: pluginv1.Direction_DIRECTION_TOOL_CALL})
		if status.Code(err) != codes.ResourceExhausted {
			t.Fatalf("1001 leaves: got %v, %v; want a ResourceExhausted error", r, err)
		}
		if !strings.Contains(err.Error(), "not inspected") || !strings.Contains(err.Error(), "1001") {
			t.Errorf("error should say what was not inspected: %v", err)
		}
	}
}

// ADR-0046 decision 4: a guard that reads coverage gets the uninspected
// field, not an error, so the plugin is not marked degraded for content it
// was never able to inspect. No spans: the whole content was not inspected.
func TestArgumentsLimitReportsUninspected(t *testing.T) {
	s, err := New(1)
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range [][]byte{jsonArray(1001, sqli), jsonArray(1001, "benign")} {
		r, err := s.Detect(context.Background(), &pluginv1.DetectRequest{Content: body, Direction: pluginv1.Direction_DIRECTION_TOOL_CALL, ReadsCoverage: true})
		if err != nil {
			t.Fatalf("1001 leaves to a guard that reads coverage: %v", err)
		}
		u := r.GetUninspected()
		if u == nil || len(u.GetSpans()) != 0 || len(r.GetDetections()) != 0 {
			t.Fatalf("1001 leaves: got %v, want the whole content uninspected and no detection", r)
		}
		if want := "coraza-crs: 1001 JSON values, over the limit of 1000 (SecArgumentsLimit)"; u.GetReason() != want {
			t.Errorf("reason = %q, want %q", u.GetReason(), want)
		}
	}
	// At the limit the content is inspected, with or without the flag.
	r, err := s.Detect(context.Background(), &pluginv1.DetectRequest{Content: jsonArray(1000, sqli), Direction: pluginv1.Direction_DIRECTION_TOOL_CALL, ReadsCoverage: true})
	if err != nil || r.GetUninspected() != nil || len(r.GetDetections()) == 0 {
		t.Fatalf("1000 leaves: got %v, %v; want CG-SQL-001 and nothing uninspected", r, err)
	}
}

// Rule 200005 (Coraza's coraza.conf-recommended: ARGUMENTS_LIMIT_REACHED in
// phase 2) is the engine's own signal that arguments were dropped. The
// loaded configuration must define it, and a match must fail the call, not
// be skipped for lack of a CRS family. inspect is called directly, past the
// leaf count check in Detect.
func TestRule200005FailsTheCall(t *testing.T) {
	s, err := New(1)
	if err != nil {
		t.Fatal(err)
	}
	args := make([][2]string, 0, 1001)
	for i := 0; i < 1001; i++ {
		args = append(args, [2]string{fmt.Sprintf("[%d]", i), "benign"})
	}
	_, err = s.inspect(args, pluginv1.Direction_DIRECTION_UNSPECIFIED)
	if status.Code(err) != codes.ResourceExhausted || !strings.Contains(err.Error(), "200005") {
		t.Fatalf("1001 arguments straight to the engine: got %v, want a ResourceExhausted error naming rule 200005", err)
	}
	if _, err = s.inspect(args[:1000], pluginv1.Direction_DIRECTION_UNSPECIFIED); err != nil {
		t.Fatalf("1000 arguments: %v", err)
	}
}

// New adds rule 200005 only when the included file does not define it, so
// a coraza-coreruleset that ships Coraza's newer file does not fail with a
// duplicate id. A commented-out 200005 (v4.25.0 has one) does not count.
func TestDefinesLimitRule(t *testing.T) {
	for _, c := range []struct {
		conf string
		want bool
	}{
		{"# SecRule TX:/^COR_/ \"!@streq 0\" \\\n#       \"id:'200005',phase:2,t:none,deny\"\n", false},
		{"SecRule ARGUMENTS_LIMIT_REACHED \"@eq 1\" \\\n    \"id:'200005',phase:2,t:none,log,deny,status:400\"\n", true},
		{`SecRule ARGUMENTS_LIMIT_REACHED "@eq 1" "id:200005,phase:2,pass"`, true},
		{`SecRule ARGS "@eq 1" "id:2000050,phase:2,pass"`, false},
		{"", false},
	} {
		if got := definesLimitRule([]byte(c.conf)); got != c.want {
			t.Errorf("definesLimitRule(%q) = %v, want %v", c.conf, got, c.want)
		}
	}
}

// Flattened paths name each leaf once: a dot or bracket inside a key is
// escaped, array indexes are bracketed, and duplicate keys keep every value,
// in document order.
func TestFlattenJSONPaths(t *testing.T) {
	for _, c := range []struct {
		in   string
		want [][2]string
	}{
		{`{"a.b":"1","a":{"b":"2"}}`, [][2]string{{`a\.b`, "1"}, {`a.b`, "2"}}},
		{`{"a":{"0":"x"},"a2":["y"]}`, [][2]string{{`a.0`, "x"}, {`a2[0]`, "y"}}},
		{`{"a[0]":"1","a":["2"]}`, [][2]string{{`a\[0\]`, "1"}, {`a[0]`, "2"}}},
		{`{"a\\.b":"1","a\\":{"b":"2"}}`, [][2]string{{`a\\\.b`, "1"}, {`a\\.b`, "2"}}},
		{`{"":{"b":"1"},"b":"2"}`, [][2]string{{`.b`, "1"}, {`b`, "2"}}},
		{`["x",["y"]]`, [][2]string{{`[0]`, "x"}, {`[1][0]`, "y"}}},
		{`{"q":"first","q":"second"}`, [][2]string{{`q`, "first"}, {`q`, "second"}}},
		{`{"n":1e5,"t":true,"z":null,"e":{},"l":[]}`, [][2]string{{`n`, "1e5"}, {`t`, "true"}, {`z`, ""}, {`e`, ""}, {`l`, ""}}},
		{`{}`, [][2]string{}},
	} {
		got := flattenJSON([]byte(c.in))
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("flattenJSON(%s) = %q, want %q", c.in, got, c.want)
		}
	}
	for _, in := range []string{"plain text", `{"a":`, `"a string"`, `{"a":1} trailing`} {
		if got := flattenJSON([]byte(in)); got != nil {
			t.Errorf("flattenJSON(%q) = %q, want nil (not a JSON document)", in, got)
		}
	}
}

// A clean statement under a colliding name must not vouch for an injection
// under the other: statement mode reads every value libinjection matched.
func TestStatementModeReadsEveryValue(t *testing.T) {
	s, err := New(1)
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		`{"query":"SELECT * FROM products WHERE id = 1 OR 1=1","query":"SELECT name FROM products WHERE id = ?"}`,
		`{"query":"SELECT name FROM products WHERE id = ?","query":"SELECT * FROM products WHERE id = 1 OR 1=1"}`,
		`{"a.b":"SELECT * FROM products WHERE id = 1 OR 1=1","a":{"b":"SELECT name FROM products WHERE id = ?"}}`,
		`{"a":{"b":"SELECT name FROM products WHERE id = ?"},"a.b":"SELECT * FROM products WHERE id = 1 OR 1=1"}`,
	} {
		r, err := s.Detect(context.Background(), &pluginv1.DetectRequest{Content: []byte(body), Direction: pluginv1.Direction_DIRECTION_TOOL_CALL})
		if err != nil {
			t.Fatal(err)
		}
		fired := false
		for _, d := range r.GetDetections() {
			fired = fired || d.GetDetectionId() == "CG-SQL-001" && d.GetScore() >= 0.5
		}
		if !fired {
			t.Errorf("%s: got %v, want CG-SQL-001 at 0.5 or more", body, r.GetDetections())
		}
	}
}
