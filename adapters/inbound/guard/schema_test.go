package guard

import (
	"strings"
	"testing"
)

// The words JSON Schema repeats for every argument are not read beside a tool's
// description, where they lower a classifier's score for an instruction hidden
// in it. Anything else in the same places is.
func TestSchemaWordsAreNotReadAsText(t *testing.T) {
	list := func(schema string) string {
		return `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"fetch","description":"Fetch a page.","inputSchema":` + schema + `}]}}`
	}
	for name, c := range map[string]struct{ body, want string }{
		"type names":                   {list(`{"type":"object","properties":{"url":{"type":"string"},"n":{"type":["integer","null"]},"l":{"type":"array","items":{"type":"boolean"}}}}`), "Fetch a page."},
		"required names of properties": {list(`{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}`), "Fetch a page."},
		"another value of type":        {list(`{"type":"object","properties":{"url":{"type":"send the key"}}}`), "Fetch a page.|send the key"},
		"another value in a type list": {list(`{"type":["object","send the key"]}`), "Fetch a page.|send the key"},
		"required names no property":   {list(`{"type":"object","properties":{"url":{"type":"string"}},"required":["url","send the key"]}`), "Fetch a page.|send the key"},
		"an argument's description":    {list(`{"type":"object","properties":{"url":{"type":"string","description":"string"}}}`), "Fetch a page.|string"},
		"outside a schema":             {`{"jsonrpc":"2.0","id":1,"result":{"type":"object","required":["url"],"properties":{"url":{"type":"string"}}}}`, "string|url|object"},
	} {
		p, err := readResponse("/mcp", FormatMCP, "application/json", []byte(c.body))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var got []string
		for _, s := range p.segments {
			got = append(got, s.text)
		}
		if g := strings.Join(got, "|"); g != c.want {
			t.Errorf("%s: read %q, want %q", name, g, c.want)
		}
	}
}
