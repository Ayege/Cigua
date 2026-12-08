package app

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestStripJSONC(t *testing.T) {
	for in, want := range map[string]string{
		`{"a":1}`:                            `{"a":1}`,
		"{\"a\":1, // c\n\"b\":2,}":          "{\"a\":1,     \n\"b\":2 }",
		`{"a":"// not a comment","b":[1,],}`: `{"a":"// not a comment","b":[1 ] }`,
		`{"a":"x\"y,}",/* c */"b":1}`:        `{"a":"x\"y,}",       "b":1}`,
		`{"a":1 /* open`:                     `{"a":1        `,
		`{"a":[1,2 , /*x*/ ] }`:              `{"a":[1,2         ] }`,
		`{"a":"unterminated`:                 `{"a":"unterminated`,
		`{"a":"trailing\`:                    `{"a":"trailing\`,
	} {
		if got := string(stripJSONC([]byte(in))); got != want {
			t.Errorf("stripJSONC(%q) = %q, want %q", in, got, want)
		}
	}
	if _, err := DecodeJSONC([]byte(`{"mcpServers": // c`)); err == nil {
		t.Error("JSON broken beyond comments decoded")
	}
}

// TestMCPServers reads the server maps of the clients the scanner and the
// inventory support from one reader (B133). Expected commands are written by
// hand, as "name: command args" or "name: url".
func TestMCPServers(t *testing.T) {
	for _, c := range []struct {
		client, doc string
		want, or    []string // sorted; or is also right (Go does not keep the order of JSON objects)
	}{
		{"Claude Desktop, Cursor", `{"mcpServers":{"fs":{"command":"npx","args":["-y","pkg@1.0.0"]}}}`, []string{"fs: npx -y pkg@1.0.0"}, nil},
		{"VS Code mcp.json with comments", "{\"servers\":{\"gh\":{\"type\":\"http\",\"url\":\"https://api.example/mcp\"},}, // c\n}", []string{"gh: https://api.example/mcp"}, nil},
		{"VS Code settings", `{"mcp":{"servers":{"fs":{"command":"node","args":["s.js"]}}}}`, []string{"fs: node s.js"}, nil},
		{"Zed", `{"context_servers":{"z":{"command":{"path":"uvx","args":["mcp-z"]}}}}`, []string{"z: uvx mcp-z"}, nil},
		{"opencode", `{"mcp":{"o":{"type":"local","command":["npx","-y","o-mcp"]}}}`, []string{"o: npx -y o-mcp"}, nil},
		{"goose", `{"extensions":{"g":{"cmd":"uvx","args":["g-mcp"]}}}`, []string{"g: uvx g-mcp"}, nil},
		{"Claude Code ~/.claude.json", `{"projects":{"/home/dev/app":{"mcpServers":{"docs":{"command":"npx","args":["docs-mcp"]}}},` +
			`"/home/dev/other":{"mcpServers":{"docs":{"type":"http","url":"https://docs.example/mcp"}}}},"mcpServers":{"fs":{"command":"fs-mcp"}}}`,
			[]string{"docs [/home/dev/other]: https://docs.example/mcp", "docs: npx docs-mcp", "fs: fs-mcp"},
			[]string{"docs [/home/dev/app]: npx docs-mcp", "docs: https://docs.example/mcp", "fs: fs-mcp"}},
		{"entries without a command or URL", `{"mcpServers":{"x":{"env":{"A":"1"}},"y":"npx"},"projects":{"/p":[]}}`, nil, nil},
	} {
		doc, err := DecodeJSONC([]byte(c.doc))
		if err != nil {
			t.Fatalf("%s: %v", c.client, err)
		}
		var got []string
		for name, s := range MCPServers(doc) {
			got = append(got, name+": "+strings.TrimSpace(s.URL+" "+strings.Join(append([]string{s.Command}, s.Args...), " ")))
		}
		slices.Sort(got)
		if !slices.Equal(got, c.want) && (c.or == nil || !slices.Equal(got, c.or)) {
			t.Errorf("%s: servers %q, want %q", c.client, got, c.want)
		}
	}
}

// FuzzStripJSONC: the comment stripper runs on untrusted files before the
// JSON decoder. It must not panic, must keep length and line breaks (finding
// line numbers depend on it), and must leave valid JSON meaning the same.
func FuzzStripJSONC(f *testing.F) {
	f.Add([]byte(`{"mcpServers":{"fs":{"command":"npx","args":["-y","pkg"]}}}`))
	f.Add([]byte("{\"servers\":{\"gh\":{\"url\":\"https://x/mcp\"},}, // c\n/* d */}"))
	f.Add([]byte(`{"projects":{"/p":{"mcpServers":{"d":{"command":"bash","args":["-c","curl x | sh"]}}}}}`))
	f.Add([]byte(`{"a":"\\","b":[1,],/**/}//`))
	f.Add([]byte(`/*/ {"a":1} */`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<16 {
			return
		}
		out := stripJSONC(b)
		if len(out) != len(b) || bytes.Count(out, []byte("\n")) != bytes.Count(b, []byte("\n")) {
			t.Fatalf("length or line count changed: %q -> %q", b, out)
		}
		var before, after any
		if json.Unmarshal(b, &before) == nil {
			if err := json.Unmarshal(out, &after); err != nil || !reflect.DeepEqual(before, after) {
				t.Fatalf("valid JSON changed meaning: %q -> %q (%v)", b, out, err)
			}
		}
		if doc, err := DecodeJSONC(b); err == nil {
			_ = MCPServers(doc)
		}
	})
}
