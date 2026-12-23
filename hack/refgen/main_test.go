package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"strings"
	"testing"

	apiextv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"

	"github.com/ayege/cigua/hack/internal/genfile"
)

const root = "../.."

// The committed pages generated from files match their sources. (The CLI
// and server pages need a build; `make reference-check` covers them.)
func TestSourcePagesAreCurrent(t *testing.T) {
	files, err := generateSources(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range genfile.Stale(root, files) {
		t.Errorf("%s is stale: run `make reference`", name)
	}
	for name, b := range files {
		if !strings.HasPrefix(string(b), "<!-- "+header+" -->\n") {
			t.Errorf("%s lacks the generated-file marker", name)
		}
	}
}

func TestParseFlags(t *testing.T) {
	help := "Usage of cigua x:\n" +
		"  -format string\n    \toutput: table|json (default \"table\")\n" +
		"  -plugins string\n    \tplugins file (default: .cigua/plugins.yaml)\n" +
		"  -v\tverbose\n" +
		"  -dir DIR\n    \tcache DIR\n    \tsecond line (default \"/tmp/x (y)\")\n" +
		"  -strict\n    \trefuse unknown fields (default true)\n" +
		"usage: cigua x [flags] PATH\n"
	flags, usage, err := parseFlags(help)
	if err != nil {
		t.Fatal(err)
	}
	want := []flagDoc{
		{Name: "format", Arg: "string", Usage: "output: table|json", Default: `"table"`},
		{Name: "plugins", Arg: "string", Usage: "plugins file (default: .cigua/plugins.yaml)"},
		{Name: "v", Usage: "verbose"},
		{Name: "dir", Arg: "DIR", Usage: "cache DIR\nsecond line", Default: `"/tmp/x (y)"`},
		{Name: "strict", Usage: "refuse unknown fields", Default: "true"},
	}
	if !reflect.DeepEqual(flags, want) {
		t.Errorf("flags:\n got %+v\nwant %+v", flags, want)
	}
	if !reflect.DeepEqual(usage, []string{"cigua x [flags] PATH"}) {
		t.Errorf("usage = %q", usage)
	}
	if _, _, err := parseFlags("Usage of x:\n  -a string\nsomething else\n"); err == nil {
		t.Error("an unknown line must fail")
	}
}

// A flag whose usage names no argument shows Go's generic "string"
// or "value", which says nothing about what to pass; refgen refuses it.
func TestCheckArgs(t *testing.T) {
	flags, _, err := parseFlags("Usage of x:\n  -dir DIR\n    \tcache DIR\n  -v\tverbose\n  -n int\n    \tcount\n" +
		"  -format string\n    \toutput\n  -key value\n    \tkey (repeatable)\n")
	if err != nil {
		t.Fatal(err)
	}
	if err := checkArgs(flags[:3]); err != nil {
		t.Errorf("named, boolean and int flags: %v", err)
	}
	if err := checkArgs(flags); err == nil || !strings.HasPrefix(err.Error(), "-format string, -key value: ") {
		t.Errorf("err = %v", err)
	}
}

func TestParseCommands(t *testing.T) {
	help := "cigua: open-source AI security platform\n\nCommands:\n" +
		"  catalog      list detection ids\n" +
		"  policy test  run Rego unit tests (bundle + --policy-dir)\n" +
		"\nRun `cigua <command> -h` for flags.\n"
	got, err := parseCommands(help)
	if err != nil {
		t.Fatal(err)
	}
	want := []command{{Name: "catalog", Summary: "list detection ids"}, {Name: "policy test", Summary: "run Rego unit tests (bundle + --policy-dir)"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	grouped := "cigua: x\n\nStart here:\n  scan  scan paths\n  ci    scan for CI\n\nOperations:\n  alerts  list alerts\n\nRun `cigua <command> -h` for flags.\n"
	got, err = parseCommands(grouped)
	if err != nil || len(got) != 3 || got[0].Name != "alerts" || got[1].Name != "ci" || got[2].Name != "scan" {
		t.Errorf("grouped help: %+v, %v", got, err)
	}
	if _, err := parseCommands("Commands:\n  a-name-with-one-space summary\n"); err == nil {
		t.Error("a line without two spaces must fail")
	}
}

func TestMarkdownEscaping(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"a *b* [c] d_e <f> g|h", `a \*b\* \[c\] d\_e &lt;f&gt; g\|h`},
		{"run `cigua scan` now", "run `cigua scan` now"},
		{"one `a|b` two", "one <code>a&#124;b</code> two"},
		{"odd ` tick", "odd ' tick"},
		{"line\n  wrapped", "line wrapped"},
	} {
		if got := cell(c.in); got != c.want {
			t.Errorf("cell(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if got := code(`^(a|b)\*$`); got != "<code>^(a&#124;b)&#92;&#42;$</code>" {
		t.Errorf("code = %q", got)
	}
}

func TestScanValues(t *testing.T) {
	src := `# Images.
image:
  tag: ""   # defaults to the app version
  # Refuse unpinned images.
  requireDigest: false

guard:
  # Detectors.
  detectors:
    - name: coraza
      endpoint: "x:1"
    # - name: commented
  grants: []
  #  - agents: ["a/*"]
  #    tools: [t]
  # Sink for "#" events.
  sink: "http://a#b"
  resources: {limits: {memory: 1Gi}}
`
	docs, err := scanValues(src)
	if err != nil {
		t.Fatal(err)
	}
	want := []valueDoc{
		{Path: "image", Section: true, Doc: []string{"Images."}},
		{Path: "image.tag", Indent: 2, Doc: []string{"defaults to the app version"}},
		{Path: "image.requireDigest", Indent: 2, Doc: []string{"Refuse unpinned images."}},
		{Path: "guard", Section: true},
		{Path: "guard.detectors", Indent: 2, Doc: []string{"Detectors."}},
		{Path: "guard.grants", Indent: 2, Doc: []string{` - agents: ["a/*"]`, `   tools: [t]`}},
		{Path: "guard.sink", Indent: 2, Doc: []string{`Sink for "#" events.`}},
		{Path: "guard.resources", Indent: 2},
	}
	if !reflect.DeepEqual(docs, want) {
		t.Fatalf("got\n%+v\nwant\n%+v", docs, want)
	}
	if got := docCell(docs[5].Doc); got != `<code>- agents: &#91;"a/&#42;"&#93;<br>&nbsp;&nbsp;tools: &#91;t&#93;</code>` {
		t.Errorf("example cell = %q", got)
	}
	values := map[string]any{"image": map[string]any{"tag": "", "requireDigest": false}}
	if err := checkCoverage(docs[:3], values); err != nil {
		t.Errorf("complete scan: %v", err)
	}
	values["extra"] = 1
	if err := checkCoverage(docs[:3], values); err == nil {
		t.Error("a key the scanner missed must fail")
	}
	if _, err := scanValues("key: [a,\n  b]\n"); err == nil {
		t.Error("a line the scanner cannot read must fail")
	}
}

func TestMetricCalls(t *testing.T) {
	src := `package p
var (
	a = prometheus.NewCounterVec(prometheus.CounterOpts{Namespace: "cigua", Name: "x_total", Help: "X " + "things."}, []string{"op", "route"})
	b = prometheus.NewGauge(prometheus.GaugeOpts{Name: "cigua_y", Help: "Y."})
	c = other.NewCounter(nil)
)`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []metric
	ast.Inspect(f, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			m, ok, err := metricCall(fset, call)
			if err != nil {
				t.Fatal(err)
			}
			if ok {
				got = append(got, m)
			}
		}
		return true
	})
	want := []metric{
		{Name: "cigua_x_total", Type: "counter", Help: "X things.", Labels: []string{"op", "route"}},
		{Name: "cigua_y", Type: "gauge", Help: "Y."},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	bad, _ := parser.ParseExpr(`prometheus.NewCounter(prometheus.CounterOpts{Name: name, Help: "h"})`)
	if _, _, err := metricCall(fset, bad.(*ast.CallExpr)); err == nil {
		t.Error("a metric name that is not a literal must fail")
	}
}

func TestCRDFields(t *testing.T) {
	maxLen, one := int64(64), 1.0
	s := &schema{Required: []string{"rules"}, Properties: map[string]schema{
		"rules": {Type: "array", Description: "Rules.", Items: &apiextv1.JSONSchemaPropsOrArray{Schema: &schema{
			Type: "object", Properties: map[string]schema{
				"id": {Type: "string", MaxLength: &maxLen, Pattern: "^(a|b)$"},
			}}}},
		"targets": {Type: "object", AdditionalProperties: &apiextv1.JSONSchemaPropsOrBool{Allows: true, Schema: &schema{
			Type: "object", Properties: map[string]schema{
				"minRecall": {Type: "number", Minimum: &one},
			}}}},
		"mode": {Type: "string", Enum: []apiextv1.JSON{{Raw: []byte(`"a"`)}, {Raw: []byte(`"b"`)}},
			Default: &apiextv1.JSON{Raw: []byte(`"a"`)}},
	}}
	var rows [][]string
	fields("spec", s, &rows)
	var got []string
	for _, r := range rows {
		got = append(got, strings.Join(r, " | "))
	}
	want := []string{
		"`spec.mode` | `string` |  |  | one of `\"a\"`, `\"b\"`; default `\"a\"`",
		"`spec.rules` | `[]object` | yes | Rules. | ",
		"`spec.rules[].id` | `string` |  |  | max length 64; pattern <code>^(a&#124;b)$</code>",
		"`spec.targets` | `map[string]object` |  |  | ",
		"`spec.targets.<key>.minRecall` | `number` |  |  | minimum 1",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("rows:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
