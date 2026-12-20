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
		if got := string(StripJSONC([]byte(in))); got != want {
			t.Errorf("StripJSONC(%q) = %q, want %q", in, got, want)
		}
	}
	if _, err := DecodeJSONC([]byte(`{"mcpServers": // c`)); err == nil {
		t.Error("JSON broken beyond comments decoded")
	}
}

// TestMCPServers reads the server maps of the clients the scanner and the
// inventory support from one reader. Expected commands are written by
// hand, as "name: command args" or "name: url", sorted.
func TestMCPServers(t *testing.T) {
	for _, c := range []struct {
		client, doc string
		want        []string
	}{
		{"Claude Desktop, Cursor", `{"mcpServers":{"fs":{"command":"npx","args":["-y","pkg@1.0.0"]}}}`, []string{"fs: npx -y pkg@1.0.0"}},
		{"VS Code mcp.json with comments", "{\"servers\":{\"gh\":{\"type\":\"http\",\"url\":\"https://api.example/mcp\"},}, // c\n}", []string{"gh: https://api.example/mcp"}},
		{"VS Code settings", `{"mcp":{"servers":{"fs":{"command":"node","args":["s.js"]}}}}`, []string{"fs: node s.js"}},
		{"Zed", `{"context_servers":{"z":{"command":{"path":"uvx","args":["mcp-z"]}}}}`, []string{"z: uvx mcp-z"}},
		{"opencode", `{"mcp":{"o":{"type":"local","command":["npx","-y","o-mcp"]}}}`, []string{"o: npx -y o-mcp"}},
		{"goose", `{"extensions":{"g":{"cmd":"uvx","args":["g-mcp"]}}}`, []string{"g: uvx g-mcp"}},
		{"goose, with a server given by uri and its own extensions", `{"extensions":{"developer":{"type":"builtin","name":"developer"},` +
			`"gh":{"type":"streamable_http","uri":"https://api.example/mcp"}}}`, []string{"gh: https://api.example/mcp"}},
		{"goose, an endpoint beside a server", `{"extensions":{"g":{"cmd":"uvx","args":["g-mcp"]},"h":{"endpoint":"https://h.example/mcp"}}}`,
			[]string{"g: uvx g-mcp", "h: https://h.example/mcp"}},
		{"goose, a type with an endpoint", `{"extensions":{"h":{"type":"sse","endpoint":"https://h.example/sse"}}}`, []string{"h: https://h.example/sse"}},
		{"OpenTelemetry Collector", `{"extensions":{"health_check":{"endpoint":"0.0.0.0:13133"},"file_storage":{"directory":"/q"},"pprof":null,` +
			`"bearertokenauth":{"scheme":"Bearer"}},"receivers":{"otlp":{}},"service":{"extensions":["health_check"]}}`, nil},
		{"OpenTelemetry Collector, with transports", `{"extensions":{"health_check":{"endpoint":"0.0.0.0:13133","transport":"tcp"},` +
			`"zpages":{"endpoint":"/run/z.sock","transport":"unix"}}}`, nil},
		{"goose, a uri and no type", `{"extensions":{"h":{"uri":"https://h.example/mcp"}}}`, []string{"h: https://h.example/mcp"}},
		{"goose, the same address under two keys", `{"extensions":{"h":{"uri":"https://h.example/mcp","endpoint":"https://h.example/mcp"}}}`,
			[]string{"h: https://h.example/mcp"}},
		{"goose, a command beside an address", `{"extensions":{"g":{"cmd":"uvx","endpoint":"https://h.example/mcp"}}}`, []string{"g: https://h.example/mcp uvx"}},
		{"an endpoint under a server key", `{"mcpServers":{"h":{"endpoint":"https://h.example/mcp"}}}`, []string{"h: https://h.example/mcp"}},
		// Projects are read in path order: the second "docs" carries its project.
		{"Claude Code ~/.claude.json", `{"projects":{"/home/dev/other":{"mcpServers":{"docs":{"type":"http","url":"https://docs.example/mcp"}}},` +
			`"/home/dev/app":{"mcpServers":{"docs":{"command":"npx","args":["docs-mcp"]}}}},"mcpServers":{"fs":{"command":"fs-mcp"}}}`,
			[]string{"docs [/home/dev/other]: https://docs.example/mcp", "docs: npx docs-mcp", "fs: fs-mcp"}},
		{"a number out of range", "{\"mcpServers\":{\"fs\":{\"timeout\":1e999,\"command\":\"npx\"}}, // c\n\"n\":-1e999}", []string{"fs: npx"}},
		{"entries without a command or URL", `{"mcpServers":{"x":{"env":{"A":"1"}},"y":"npx"},"projects":{"/p":[]}}`, nil},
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
		if !slices.Equal(got, c.want) {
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
		out := StripJSONC(b)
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

// TestMCPConfigFormat: the agent-config scanner and the inventory
// pick MCP configs by one name list, and under any other name by a look at
// the bytes that never decodes a JSON, TOML or YAML file without a server
// map key. Expected values are hand-built.
func TestMCPConfigFormat(t *testing.T) {
	for _, c := range []struct {
		path, body string
		want       MCPFormat
	}{
		{"repo/.mcp.json", "", MCPJSON},
		{"repo/tools.mcp.json", "", MCPJSON},
		{"home/.codeium/windsurf/mcp_config.json", "", MCPJSON},
		{"home/.roo/MCP_SETTINGS.json", "", MCPJSON},
		{"home/.gemini/settings.json", "", MCPJSON},
		{"repo/.vscode/settings.json", "", MCPJSON},
		{"repo/settings.json", `{"editor.tabSize": 2}`, MCPNone},
		{"repo/agents.json", `{"mcpServers": {}}`, MCPJSON},
		{"repo/zed.jsonc", `{"context_servers": {}}`, MCPJSON},
		{"repo/goose.json", `{"extensions": {}}`, MCPJSON},
		{"repo/opencode.json", `{"mcp": {}}`, MCPJSON},
		{"repo/hidden.json", `{"mcp\u0053erver\u0073": {}}`, MCPJSON}, // every key text escaped
		{"repo/page.json", `{"html": "\u003cb\u003e caf\u00e9"}`, MCPNone},
		{"repo/package.json", `{"name": "x", "dependencies": {}}`, MCPNone},
		{"home/.codex/config.toml", "model = \"o4\"\n[mcp_servers.docs]\ncommand = \"npx\"\n", MCPTOML},
		{"repo/pyproject.toml", "[project]\nname = \"mcp_servers\"\n", MCPNone},
		{"home/goose/config.yaml", "extensions:\n  gh:\n    cmd: npx\n", MCPYAML},
		{"repo/ci.yml", "jobs:\n  servers: {}\n", MCPNone}, // not a top-level key
		{"repo/notes.txt", `{"mcpServers": {}}`, MCPNone},
	} {
		if got := MCPConfigFormat(c.path, []byte(c.body)); got != c.want {
			t.Errorf("MCPConfigFormat(%q) = %d, want %d", c.path, got, c.want)
		}
	}
}

// TestMCPServersTOML: the Codex reader moved from the scanner keeps
// string values, arrays and env tables, and drops a table with neither a
// command nor a URL.
func TestMCPServersTOML(t *testing.T) {
	got := MCPServersTOML([]byte("[mcp_servers.docs]\ncommand = \"npx\"\nargs = [\n  \"-y\",\n  'docs-mcp@1.0.0',\n]\n" +
		"[mcp_servers.docs.env]\nTOKEN = \"x\" # comment\n[mcp_servers.\"remote\"]\nurl = 'https://r.example/mcp'\n[mcp_servers.empty]\nenabled = true\n"))
	want := map[string]MCPServer{
		"docs":   {Command: "npx", Args: []string{"-y", "docs-mcp@1.0.0"}, Env: map[string]string{"TOKEN": "x"}},
		"remote": {URL: "https://r.example/mcp"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}
