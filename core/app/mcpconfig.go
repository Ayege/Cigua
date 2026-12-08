package app

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
)

// The MCP client configuration reader the agent-config scanner and the
// filesystem inventory share (B133): a server the scanner checks is a server
// the inventory lists, whatever client wrote the file.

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
}

// DecodeJSONC decodes a JSON object, and when that fails tries again as JSON
// with comments and trailing commas: editors such as VS Code and Cursor read
// their settings and mcp.json that way, so a comment must not hide a server.
// The error returned is the strict decoder's.
func DecodeJSONC(b []byte) (map[string]any, error) {
	var doc map[string]any
	err := json.Unmarshal(b, &doc)
	if err == nil {
		return doc, nil
	}
	if json.Unmarshal(stripJSONC(b), &doc) == nil {
		return doc, nil
	}
	return nil, err
}

// stripJSONC blanks // and /* */ comments and trailing commas outside
// strings. Bytes are replaced by spaces (newlines are kept), so the output
// has the input's length and offsets and line numbers still match.
func stripJSONC(b []byte) []byte {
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
