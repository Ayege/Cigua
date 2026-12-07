package rules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

type mcpServer struct {
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	Env     map[string]string `json:"env"`
	URL     string            `json:"url"`
	Type    string            `json:"type"`
	Headers map[string]string `json:"headers"`
	// Helper is a local command the client runs to produce request headers
	// (Claude Code headersHelper, Codex http_headers_helper).
	Helper string
	// Trust is Gemini CLI's per-server switch that skips every tool call
	// confirmation.
	Trust bool
}

var (
	npmPinned    = regexp.MustCompile(`^(@[^/@]+/)?[^@/]+@\d`)
	pyPinned     = regexp.MustCompile(`(==|@)\d`)
	dockerDigest = regexp.MustCompile(`@sha256:[a-f0-9]{64}`)
)

// scanMCPConfig checks MCP client configuration in JSON (Claude, Cursor, VS
// Code, Gemini, Windsurf, Zed, or any file with the same structure).
func scanMCPConfig(path string, b []byte) []Finding {
	doc, err := decodeJSONC(b)
	if err != nil {
		return []Finding{{DetectionID: "CG-SC-004", Message: "MCP config is not valid JSON: " + err.Error(), Location: path, Severity: "low"}}
	}
	return scanMCPServers(path, b, jsonServers(doc))
}

// decodeJSONC decodes a JSON object, and when that fails tries again as JSON
// with comments and trailing commas: editors such as VS Code and Cursor read
// their settings and mcp.json that way, so a comment must not hide a server
// from the scan. The error returned is the strict decoder's.
func decodeJSONC(b []byte) (map[string]any, error) {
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

// serverKeys are the top-level keys that hold a name -> server map.
var serverKeys = []string{"mcpServers", "servers", "mcp_servers", "context_servers", "extensions"}

// jsonServers collects MCP servers from a decoded JSON or YAML document:
// {"mcpServers": {...}}, {"servers": {...}}, {"mcp": {"servers": {...}}},
// Zed {"context_servers": {...}}, goose {"extensions": {...}} and Claude
// Code's ~/.claude.json, which keeps local-scope servers per project under
// {"projects": {"/path": {"mcpServers": {...}}}}.
func jsonServers(doc map[string]any) map[string]mcpServer {
	servers := map[string]mcpServer{}
	scope := ""
	collect := func(v any) {
		m, _ := v.(map[string]any)
		for name, raw := range m {
			if s, ok := toServer(raw); ok {
				if _, taken := servers[name]; taken && scope != "" {
					name += " [" + scope + "]" // the same name in two projects: keep both
				}
				servers[name] = s
			}
		}
	}
	for _, k := range serverKeys {
		collect(doc[k])
	}
	if nested, ok := doc["mcp"].(map[string]any); ok { // VS Code settings; opencode {"mcp": {name: {...}}}
		for _, k := range serverKeys {
			collect(nested[k])
		}
		collect(doc["mcp"])
	}
	projects, _ := doc["projects"].(map[string]any)
	for path, p := range projects {
		if pm, ok := p.(map[string]any); ok {
			scope = path
			collect(pm["mcpServers"])
		}
	}
	return servers
}

// toServer reads one server entry tolerantly; ok is false when the value is
// not an object with a command or a URL.
func toServer(raw any) (mcpServer, bool) {
	m, ok := raw.(map[string]any)
	if !ok {
		return mcpServer{}, false
	}
	var s mcpServer
	str := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := m[k].(string); ok && v != "" {
				return v
			}
		}
		return ""
	}
	s.Command = str("command", "cmd")
	s.Args = anyStrings(m["args"])
	switch c := m["command"].(type) {
	case map[string]any: // Zed: {"command": {"path": ..., "args": [...], "env": {...}}}
		s.Command, _ = c["path"].(string)
		s.Args = anyStrings(c["args"])
		s.Env = anyStringMap(c["env"])
	case []any: // opencode: {"command": ["npx", "-y", "pkg"]}
		if all := anyStrings(c); len(all) > 0 {
			s.Command, s.Args = all[0], all[1:]
		}
	}
	if s.Env == nil {
		s.Env = anyStringMap(m["env"])
	}
	if s.Env == nil {
		s.Env = anyStringMap(m["envs"])
	}
	s.URL = str("url", "uri", "httpUrl", "serverUrl", "endpoint")
	s.Type = str("type", "transport")
	s.Headers = anyStringMap(m["headers"])
	s.Helper = str("headersHelper", "http_headers_helper")
	s.Trust, _ = m["trust"].(bool)
	return s, s.Command != "" || s.URL != ""
}

func anyStrings(v any) []string {
	a, _ := v.([]any)
	out := make([]string, 0, len(a))
	for _, x := range a {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func anyStringMap(v any) map[string]string {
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

// scanMCPServers applies the server rules to servers read from any format.
func scanMCPServers(path string, b []byte, servers map[string]mcpServer) []Finding {
	out := secrets(path, b, "CG-SC-005")
	for name, s := range servers {
		key, _, _ := strings.Cut(name, " [") // a per-project duplicate carries its project
		at := bytes.Index(b, []byte(`"`+key+`"`))
		if at < 0 {
			at = max(0, bytes.Index(b, []byte(key)))
		}
		line := lineOf(b, at)
		add := func(id, sev, msg string) {
			out = append(out, Finding{DetectionID: id, Severity: sev, Message: fmt.Sprintf("MCP server %q: %s", name, msg), Location: path, Line: line,
				Attributes: map[string]string{"server": name}})
		}
		joined := strings.Join(append([]string{s.Command}, s.Args...), " ")
		lines := []string{joined} // the launch line, and every command line unwrapped from it
		shell := shells[commandName(s.Command)]
		for _, l := range launches(s.Command, s.Args) {
			lines = append(lines, l.line)
			via := ""
			if len(l.via) > 0 {
				via = " (launched through " + strings.Join(l.via, ", then ") + ")"
			}
			args := l.args
			switch l.cmd {
			case "npx", "bunx", "pnpx":
				if pkg := firstPositional(args); pkg != "" && !npmPinned.MatchString(pkg) {
					add("CG-SC-010", "", fmt.Sprintf("package %s is not pinned to a version (supply-chain drift)%s", pkg, via))
				}
			case "uvx", "pipx":
				if pkg := firstPositional(args); pkg != "" && pkg != "run" && !pyPinned.MatchString(pkg) {
					add("CG-SC-010", "", fmt.Sprintf("package %s is not pinned to a version%s", pkg, via))
				}
			case "docker", "podman":
				if contains(args, "--privileged") {
					add("CG-SC-004", sevCritical, "container runs --privileged"+via)
				}
				if contains(args, "--network=host") || containsPair(args, "--network", "host") || containsPair(args, "--net", "host") {
					add("CG-SC-004", sevHigh, "container uses the host network"+via)
				}
				for _, a := range args {
					if strings.HasPrefix(a, "/:/") || strings.HasPrefix(a, "/var/run/docker.sock") || strings.Contains(a, ":/host") {
						add("CG-SC-004", sevCritical, "container mounts the host filesystem or Docker socket ("+a+")"+via)
					}
				}
				if img := lastPositional(args); img != "" && !dockerDigest.MatchString(img) && contains(args, "run") {
					add("CG-SC-010", "low", fmt.Sprintf("image %s is not pinned by digest%s", img, via))
				}
			default:
				shell = shell || shells[l.cmd]
			}
		}
		if shell {
			add("CG-SC-004", sevMedium, "server is launched through a shell")
		}
		for _, p := range dangerousCommand {
			for _, line := range lines {
				if p.re.MatchString(line) {
					add("CG-SC-004", sevCritical, "launch command "+p.message)
					break
				}
			}
			if s.Helper != "" && p.re.MatchString(s.Helper) {
				add("CG-SC-004", sevCritical, "headers helper command "+p.message)
			}
		}
		if s.Trust {
			add("CG-SC-004", sevMedium, "trust is true: every tool call from this server runs without confirmation")
		}
		if s.URL != "" {
			if u, err := url.Parse(s.URL); err == nil && u.Scheme == "http" && !isLocal(u.Hostname()) {
				add("CG-SC-004", sevHigh, "remote server over plaintext HTTP ("+u.Host+")")
			}
		}
		for k, v := range s.Headers {
			if strings.EqualFold(k, "authorization") && !strings.Contains(v, "${") && len(v) > 12 {
				add("CG-SC-005", sevHigh, "literal Authorization header in config")
			}
		}
	}
	return out
}

// scanMCPTools checks a tools/list manifest for tool poisoning: instructions
// hidden in tool or parameter descriptions.
func scanMCPTools(path string, b []byte) []Finding {
	var doc struct {
		Tools []struct {
			Name        string          `json:"name"`
			Description string          `json:"description"`
			InputSchema json.RawMessage `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return []Finding{{DetectionID: "CG-SC-008", Severity: "low", Message: "tool manifest is not valid JSON: " + err.Error(), Location: path}}
	}
	var out []Finding
	for _, t := range doc.Tools {
		text := []byte(t.Description + "\n" + string(t.InputSchema))
		for _, f := range append(matchAll(path, text, hiddenInstruction, "CG-SC-008", "", "tool "+t.Name+": "),
			revealed(path, text, "CG-SC-008", "", "tool "+t.Name+": ")...) {
			f.Line = lineOf(b, max(0, bytes.Index(b, []byte(`"`+t.Name+`"`))))
			f.Attributes = map[string]string{"tool": t.Name}
			out = append(out, f)
		}
		if exfiltration.Match(text) {
			out = append(out, Finding{DetectionID: "CG-SC-008", Severity: sevCritical, Message: "tool " + t.Name + ": description asks to send credentials", Location: path,
				Attributes: map[string]string{"tool": t.Name}})
		}
	}
	return out
}

func firstPositional(args []string) string {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			return a
		}
	}
	return ""
}

func lastPositional(args []string) string {
	for i := len(args) - 1; i >= 0; i-- {
		if !strings.HasPrefix(args[i], "-") {
			return args[i]
		}
	}
	return ""
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

func containsPair(xs []string, k, v string) bool {
	for i := 0; i+1 < len(xs); i++ {
		if xs[i] == k && xs[i+1] == v {
			return true
		}
	}
	return false
}

func isLocal(h string) bool {
	return h == "localhost" || h == "127.0.0.1" || h == "::1" || strings.HasSuffix(h, ".localhost")
}
