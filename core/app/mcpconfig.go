package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// The MCP client configuration reader the agent-config scanner and the
// filesystem inventory share: a server the scanner checks is a
// server the inventory lists, whatever client wrote the file and whatever
// it is called.

// mcpConfigNames are the file names MCP clients give their configuration.
var mcpConfigNames = map[string]bool{".mcp.json": true, "mcp.json": true, "claude_desktop_config.json": true,
	"mcp_config.json": true, "mcp_settings.json": true}

// IsMCPConfigName reports a file that is an MCP client configuration by its
// name: .mcp.json and *.mcp.json (Claude Code), mcp.json (Cursor, VS Code),
// claude_desktop_config.json, mcp_config.json (Windsurf), mcp_settings.json
// (Cline, Roo Code), and settings.json under .gemini or .vscode. A file
// under any other name is recognised by content (MCPConfigFormat).
func IsMCPConfigName(path string) bool {
	lower := strings.ToLower(filepath.Base(path))
	if mcpConfigNames[lower] || strings.HasSuffix(lower, ".mcp.json") {
		return true
	}
	return lower == "settings.json" && (strings.Contains(path, ".gemini") || strings.Contains(path, ".vscode"))
}

// MCPFormat is how a file is read as an MCP client configuration.
type MCPFormat int

// MCP configuration formats.
const (
	MCPNone MCPFormat = iota
	MCPJSON           // JSON or JSONC: DecodeJSONC, then MCPServers
	MCPTOML           // a Codex config.toml: MCPServersTOML
	MCPYAML           // goose config.yaml: the caller decodes it (the core has no YAML parser), then MCPServers
)

var (
	// mcpJSONKeys are the JSON text one of MCPServers' keys leaves: "servers",
	// "mcpServers", "mcp_servers" and "context_servers" end in ervers", and
	// "extensions" and "mcp" are quoted keys. mcpYAMLKeys are the same text
	// without the quotes: every key mcpYAMLHint matches holds one, so they
	// are checked before the regular expression.
	mcpJSONKeys = []string{`ervers"`, `"extensions"`, `"mcp"`}
	mcpYAMLKeys = []string{"ervers", "extensions", "mcp"}
	// mcpKeyEscape is a \u escape of an ASCII letter: a key hidden from
	// mcpJSONKeys spells one of its letters that way ("mcp\u0053erver\u0073").
	// Other escapes (\u003c from Go's encoder, accented letters) do not count,
	// so JSON with escaped text is not decoded for nothing.
	mcpKeyEscape = regexp.MustCompile(`\\u00(?:[46][1-9a-fA-F]|[57][0-9aA])`)
	mcpTOMLHint  = regexp.MustCompile(`(?m)^[ \t]*\[mcp_servers\.`)
	mcpYAMLHint  = regexp.MustCompile(`(?m)^(extensions|mcpServers|mcp_servers|servers|mcp)[ \t]*:`)
)

// MCPConfigFormat says whether and how to read a file as an MCP client
// configuration: by its name (IsMCPConfigName), or under any other name by
// its extension and a look at its bytes before anything is decoded: JSON or
// JSONC with the text of a server map key or an escaped letter that may
// hide one, TOML with an [mcp_servers.NAME] table, YAML with a server map
// key at the top level. So a tree's other JSON, TOML and YAML files are
// never decoded. MCPJSON and MCPYAML mean the file may hold servers;
// MCPServers on the decoded document decides.
func MCPConfigFormat(path string, b []byte) MCPFormat {
	if IsMCPConfigName(path) {
		return MCPJSON
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json", ".jsonc":
		if containsAny(b, mcpJSONKeys) || mcpKeyEscape.Match(b) {
			return MCPJSON
		}
	case ".toml":
		if bytes.Contains(b, []byte("mcp_servers")) && mcpTOMLHint.Match(b) {
			return MCPTOML
		}
	case ".yaml", ".yml":
		if containsAny(b, mcpYAMLKeys) && mcpYAMLHint.Match(b) {
			return MCPYAML
		}
	}
	return MCPNone
}

func containsAny(b []byte, subs []string) bool {
	return slices.ContainsFunc(subs, func(s string) bool { return bytes.Contains(b, []byte(s)) })
}

// MCPServer is one server entry of an MCP client configuration.
type MCPServer struct {
	Command string
	Args    []string
	Env     map[string]string
	URL     string
	Type    string
	Headers map[string]string
	// Helper is a local command the client runs to produce request headers
	// (Claude Code headersHelper, Codex http_headers_helper).
	Helper string
	// Trust is Gemini CLI's per-server switch that skips every tool call
	// confirmation.
	Trust bool
	// AutoApprove names the tools a client calls without asking (Cline and
	// Roo Code alwaysAllow, Cline and Amazon Q autoApprove).
	AutoApprove []string
}

// DecodeJSONC decodes a JSON object, and when that fails tries again as JSON
// with comments and trailing commas: editors such as VS Code and Cursor read
// their settings and mcp.json that way, so a comment must not hide a server.
// The error returned is the strict decoder's.
func DecodeJSONC(b []byte) (map[string]any, error) {
	doc, err := decodeObject(b)
	if err == nil {
		return doc, nil
	}
	if doc, jsonc := decodeObject(StripJSONC(b)); jsonc == nil {
		return doc, nil
	}
	return nil, err
}

// decodeObject decodes a JSON object. A number that float64 cannot hold
// (1e999) is left at zero and the rest is kept: JavaScript and Python read such
// a file, so it must not hide what else is in it.
func decodeObject(b []byte) (map[string]any, error) {
	var doc map[string]any
	err := json.Unmarshal(b, &doc)
	if wrong := (*json.UnmarshalTypeError)(nil); errors.As(err, &wrong) && doc != nil {
		err = nil
	}
	return doc, err
}

// StripJSONC blanks // and /* */ comments and trailing commas outside
// strings. Bytes are replaced by spaces (newlines are kept), so the output
// has the input's length and offsets and line numbers still match.
func StripJSONC(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	blank := func(i int) {
		if out[i] != '\n' && out[i] != '\r' {
			out[i] = ' '
		}
	}
	lastComma := -1 // a comma followed so far only by whitespace and comments
	for i := 0; i < len(b); i++ {
		switch c := b[i]; {
		case c == '"':
			lastComma = -1
			for i++; i < len(b) && b[i] != '"'; i++ {
				if b[i] == '\\' {
					i++
				}
			}
		case c == '/' && i+1 < len(b) && b[i+1] == '/':
			for ; i < len(b) && b[i] != '\n'; i++ {
				blank(i)
			}
		case c == '/' && i+1 < len(b) && b[i+1] == '*':
			end := bytes.Index(b[i+2:], []byte("*/"))
			stop := len(b)
			if end >= 0 {
				stop = i + 2 + end + 2
			}
			for ; i < stop; i++ {
				blank(i)
			}
			i--
		case c == ',':
			lastComma = i
		case c == '}' || c == ']':
			if lastComma >= 0 {
				out[lastComma] = ' '
			}
			lastComma = -1
		case c != ' ' && c != '\t' && c != '\n' && c != '\r':
			lastComma = -1
		}
	}
	return out
}

// mcpServerKeys are the top-level keys that hold a name -> server map.
var mcpServerKeys = []string{"mcpServers", "servers", "mcp_servers", "context_servers", "extensions"}

// MCPServers collects MCP servers from a decoded JSON or YAML document:
// {"mcpServers": {...}}, {"servers": {...}}, {"mcp": {"servers": {...}}},
// Zed {"context_servers": {...}}, goose {"extensions": {...}} and Claude
// Code's ~/.claude.json, which keeps local-scope servers per project under
// {"projects": {"/path": {"mcpServers": {...}}}}. A project server whose
// name is already taken is kept as "name [/path]"; projects are read in path
// order, so the same file always gives the same names.
func MCPServers(doc map[string]any) map[string]MCPServer {
	servers := map[string]MCPServer{}
	collect := func(v any, project string) {
		m, _ := v.(map[string]any)
		for name, raw := range m {
			if s, ok := toMCPServer(raw); ok {
				if _, taken := servers[name]; taken && project != "" {
					name += " [" + project + "]"
				}
				servers[name] = s
			}
		}
	}
	for _, k := range mcpServerKeys {
		if k == "extensions" && isCollector(doc[k]) {
			continue
		}
		collect(doc[k], "")
	}
	if nested, ok := doc["mcp"].(map[string]any); ok { // VS Code settings; opencode {"mcp": {name: {...}}}
		for _, k := range mcpServerKeys {
			collect(nested[k], "")
		}
		collect(nested, "")
	}
	projects, _ := doc["projects"].(map[string]any)
	for _, path := range slices.Sorted(maps.Keys(projects)) {
		if pm, ok := projects[path].(map[string]any); ok {
			collect(pm["mcpServers"], path)
		}
	}
	return servers
}

// isCollector reports a map of OpenTelemetry Collector extensions
// (health_check: {endpoint: ..., transport: tcp}), which a Collector
// configuration keeps under the key goose keeps its servers under: no entry
// with an address has a type, or an address under a key other than endpoint.
// goose gives every entry a type, and its address as cmd or uri.
func isCollector(v any) bool {
	m, _ := v.(map[string]any)
	for _, raw := range m {
		if _, ok := toMCPServer(raw); !ok {
			continue
		}
		e := maps.Clone(raw.(map[string]any))
		delete(e, "endpoint")
		if _, ok := toMCPServer(e); ok || e["type"] != nil {
			return false
		}
	}
	return true
}

// toMCPServer reads one server entry tolerantly; ok is false when the value
// is not an object with a command or a URL.
func toMCPServer(raw any) (MCPServer, bool) {
	m, ok := raw.(map[string]any)
	if !ok {
		return MCPServer{}, false
	}
	var s MCPServer
	first := func(keys ...string) string { // the first non-empty string value
		for _, k := range keys {
			if v, ok := m[k].(string); ok && v != "" {
				return v
			}
		}
		return ""
	}
	s.Command = first("command", "cmd")
	s.Args = toStrings(m["args"])
	switch c := m["command"].(type) {
	case map[string]any: // Zed: {"command": {"path": ..., "args": [...], "env": {...}}}
		s.Command, _ = c["path"].(string)
		s.Args = toStrings(c["args"])
		s.Env = toStringMap(c["env"])
	case []any: // opencode: {"command": ["npx", "-y", "pkg"]}
		if all := toStrings(c); len(all) > 0 {
			s.Command, s.Args = all[0], all[1:]
		}
	}
	if s.Env == nil {
		s.Env = toStringMap(m["env"])
	}
	if s.Env == nil {
		s.Env = toStringMap(m["envs"])
	}
	s.URL = first("url", "uri", "httpUrl", "serverUrl", "endpoint")
	s.Type = first("type", "transport")
	s.Headers = toStringMap(m["headers"])
	s.Helper = first("headersHelper", "http_headers_helper")
	s.Trust, _ = m["trust"].(bool)
	for _, k := range []string{"alwaysAllow", "autoApprove", "always_allow", "auto_approve"} {
		s.AutoApprove = append(s.AutoApprove, toStrings(m[k])...)
	}
	return s, s.Command != "" || s.URL != ""
}

// toStringMap keeps the string values of a JSON object; nil when v is not one.
func toStringMap(v any) map[string]string {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	out := map[string]string{}
	for k, x := range m {
		if s, ok := x.(string); ok {
			out[k] = s
		}
	}
	return out
}

var (
	tomlSection = regexp.MustCompile(`^\[\s*mcp_servers\.(?:"([^"]+)"|'([^']+)'|([A-Za-z0-9_-]+))(\.env|\.headers|\.http_headers)?\s*\]$`)
	tomlKV      = regexp.MustCompile(`^("[^"]+"|'[^']+'|[A-Za-z0-9_-]+)\s*=\s*(.+)$`)
	tomlPair    = regexp.MustCompile(`("[^"]+"|'[^']+'|[A-Za-z0-9_-]+)\s*=\s*("(?:[^"\\]|\\.)*"|'[^']*')`)
	tomlString  = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|'[^']*'`)
)

// MCPServersTOML is a small reader for the [mcp_servers.NAME] tables of a
// Codex config.toml: string values, string arrays and inline or sub-tables
// for env and headers. It is not a TOML parser; anything else in the file is
// ignored.
func MCPServersTOML(b []byte) map[string]MCPServer {
	servers := map[string]MCPServer{}
	name, sub := "", ""
	lines := strings.Split(string(b), "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			name, sub = "", ""
			if m := tomlSection.FindStringSubmatch(line); m != nil {
				name, sub = m[1]+m[2]+m[3], m[4]
				if _, ok := servers[name]; !ok {
					servers[name] = MCPServer{}
				}
			}
			continue
		}
		m := tomlKV.FindStringSubmatch(line)
		if name == "" || m == nil {
			continue
		}
		key, val := tomlUnquote(m[1]), strings.TrimSpace(m[2])
		// A multi-line array continues until its bracket closes.
		for strings.HasPrefix(val, "[") && !strings.Contains(val, "]") && i+1 < len(lines) && len(val) < 1<<16 {
			i++
			val += " " + strings.TrimSpace(lines[i])
		}
		s := servers[name]
		switch {
		case sub == ".env":
			if s.Env == nil {
				s.Env = map[string]string{}
			}
			s.Env[key] = tomlUnquote(val)
		case sub != "":
			if s.Headers == nil {
				s.Headers = map[string]string{}
			}
			s.Headers[key] = tomlUnquote(val)
		case key == "command":
			s.Command = tomlUnquote(val)
		case key == "url":
			s.URL = tomlUnquote(val)
		case key == "http_headers_helper":
			s.Helper = tomlUnquote(val)
		case key == "args":
			s.Args = tomlArray(val)
		case key == "env" || key == "headers" || key == "http_headers":
			pairs := map[string]string{}
			for _, p := range tomlPair.FindAllStringSubmatch(val, -1) {
				pairs[tomlUnquote(p[1])] = tomlUnquote(p[2])
			}
			if key == "env" {
				s.Env = pairs
			} else {
				s.Headers = pairs
			}
		}
		servers[name] = s
	}
	for n, s := range servers {
		if s.Command == "" && s.URL == "" {
			delete(servers, n)
		}
	}
	return servers
}

func tomlArray(v string) []string {
	var out []string
	for _, s := range tomlString.FindAllString(v, -1) {
		out = append(out, tomlUnquote(s))
	}
	return out
}

func tomlUnquote(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && v[0] == '"' {
		if end := tomlString.FindString(v); end != "" {
			var s string
			if json.Unmarshal([]byte(end), &s) == nil {
				return s
			}
			return strings.Trim(end, `"`)
		}
	}
	if len(v) >= 2 && v[0] == '\'' {
		if end := strings.IndexByte(v[1:], '\''); end >= 0 {
			return v[1 : 1+end]
		}
	}
	if i := strings.Index(v, " #"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	return v
}
