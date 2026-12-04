package rules

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"sigs.k8s.io/yaml"
)

// This file classifies files by structure instead of by name, and holds the
// rules for the formats that needs: Codex TOML, goose YAML, Claude Code
// settings, .env files, markdown comments and text hidden by encoding.

// contentCandidate reports whether an unrecognized file name is worth reading
// to classify it by content.
func contentCandidate(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json", ".jsonc", ".toml", ".yaml", ".yml", ".md", ".markdown":
		return true
	}
	return false
}

var (
	tomlMCPSection = regexp.MustCompile(`(?m)^[ \t]*\[mcp_servers\.`)
	yamlMCPHint    = regexp.MustCompile(`(?m)^(extensions|mcpServers|mcp_servers|servers|mcp)[ \t]*:`)
)

// ClassifyContent returns the file type for a file whose name says nothing:
// any JSON or YAML document with an MCP server map, a Codex TOML config, a
// tool manifest, or markdown with HTML comments.
func ClassifyContent(path string, b []byte) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json", ".jsonc":
		doc, err := decodeJSONC(b)
		if err != nil {
			return ""
		}
		if len(jsonServers(doc)) > 0 {
			return kindMCPConfig
		}
		if isToolManifest(doc) {
			return "mcp_tools"
		}
	case ".toml":
		if tomlMCPSection.Match(b) {
			return "mcp_toml"
		}
	case ".yaml", ".yml":
		if yamlMCPHint.Match(b) && len(yamlServers(b)) > 0 {
			return "mcp_yaml"
		}
	case ".md", ".markdown":
		if bytes.Contains(b, []byte("<!--")) || tagRun.Match(b) {
			return "markdown"
		}
	}
	return ""
}

// isToolManifest reports a tools/list shape: {"tools": [{name, description}]}.
func isToolManifest(doc map[string]any) bool {
	tools, _ := doc["tools"].([]any)
	for _, t := range tools {
		m, _ := t.(map[string]any)
		_, hasName := m["name"].(string)
		_, hasDesc := m["description"].(string)
		if hasName && hasDesc {
			return true
		}
	}
	return false
}

// inRulesDir reports instruction directories of AI coding tools.
func inRulesDir(path string) bool {
	p := "/" + strings.ToLower(filepath.ToSlash(path))
	for _, d := range []string{"/.cursor/rules/", "/.windsurf/rules/", "/.clinerules/", "/.github/instructions/", "/.roo/rules/",
		"/.claude/commands/", "/.claude/agents/", "/.continue/rules/", "/.amazonq/rules/", "/.kiro/steering/"} {
		if strings.Contains(p, d) {
			return true
		}
	}
	return false
}

// isEnvFile matches .env, .env.local and prod.env but not templates.
func isEnvFile(lower string) bool {
	for _, t := range []string{".example", ".sample", ".template", ".dist", ".defaults", ".tpl"} {
		if strings.HasSuffix(lower, t) {
			return false
		}
	}
	return lower == ".env" || strings.HasPrefix(lower, ".env.") || strings.HasSuffix(lower, ".env")
}

// yamlServers reads MCP servers from YAML (goose config.yaml "extensions",
// or the JSON key names in YAML form).
func yamlServers(b []byte) map[string]mcpServer {
	var doc map[string]any
	if yaml.Unmarshal(b, &doc) != nil {
		return nil
	}
	return jsonServers(doc)
}

var (
	tomlSection = regexp.MustCompile(`^\[\s*mcp_servers\.(?:"([^"]+)"|'([^']+)'|([A-Za-z0-9_-]+))(\.env|\.headers|\.http_headers)?\s*\]$`)
	tomlKV      = regexp.MustCompile(`^("[^"]+"|'[^']+'|[A-Za-z0-9_-]+)\s*=\s*(.+)$`)
	tomlPair    = regexp.MustCompile(`("[^"]+"|'[^']+'|[A-Za-z0-9_-]+)\s*=\s*("(?:[^"\\]|\\.)*"|'[^']*')`)
)

// tomlServers is a small reader for the [mcp_servers.NAME] tables of a Codex
// config.toml: string values, string arrays and inline or sub-tables for env.
// It is not a TOML parser; anything else in the file is ignored.
func tomlServers(b []byte) map[string]mcpServer {
	servers := map[string]mcpServer{}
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
					servers[name] = mcpServer{}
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

var tomlString = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|'[^']*'`)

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

// envSecret matches NAME=value lines whose name says the value is a secret.
var envSecret = regexp.MustCompile(`(?m)^[ \t]*(?:export[ \t]+)?([A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Za-z0-9_]*)[ \t]*=[ \t]*["']?([^\s"'#]{12,})`)

// envNotSecret excludes names that describe a secret without holding one.
var envNotSecret = regexp.MustCompile(`(?i)(PUBLIC|_(PATH|FILE|DIR|URL|URI|ID|NAME|ALG|ALGORITHM|TYPE|HEADER|PREFIX|TTL|EXPIRY|EXPIRES|LENGTH|ROTATION)$)`)

// scanEnv reports literal secrets in .env files.
func scanEnv(path string, b []byte) []Finding {
	out := secrets(path, b, "CG-SC-005")
	seen := map[int]bool{}
	for _, f := range out {
		seen[f.Line] = true
	}
	for _, m := range envSecret.FindAllSubmatchIndex(b, 50) {
		l, val := lineOf(b, m[0]), string(b[m[4]:m[5]])
		if seen[l] || looksLikePlaceholder(val) || envNotSecret.Match(b[m[2]:m[3]]) || strings.HasPrefix(val, "$") || strings.HasPrefix(val, "op://") || strings.HasPrefix(val, "vault:") {
			continue
		}
		seen[l] = true
		out = append(out, Finding{DetectionID: "CG-SC-005", Message: "plaintext " + string(b[m[2]:m[3]]) + " value in env file", Location: path, Line: l, Evidence: mask(val)})
	}
	return out
}

// scanClaudeSettings checks Claude Code settings: hook commands, over-broad
// permissions and MCP servers.
func scanClaudeSettings(path string, b []byte) []Finding {
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		return []Finding{{DetectionID: "CG-SC-004", Message: "settings file is not valid JSON: " + err.Error(), Location: path, Severity: "low"}}
	}
	out := scanMCPServers(path, b, jsonServers(doc)) // includes plaintext secrets
	add := func(sev, msg, needle string) {
		out = append(out, Finding{DetectionID: "CG-SC-004", Severity: sev, Message: msg, Location: path,
			Line: lineOf(b, max(0, bytes.Index(b, []byte(needle))))})
	}
	var cmds []string
	collectCommands(doc["hooks"], 0, &cmds)
	for _, c := range cmds {
		needle := c
		if j, err := json.Marshal(c); err == nil {
			needle = string(j)
		}
		cb := []byte(c)
		for _, p := range dangerousCommand {
			if p.re.Match(cb) {
				add(sevCritical, "hook command "+p.message, needle)
			}
		}
		if exfiltration.Match(cb) || (credentialRead.Match(cb) && networkSend.Match(cb)) {
			add(sevCritical, "hook command sends credentials or secrets to the network", needle)
		}
	}
	if perms, ok := doc["permissions"].(map[string]any); ok {
		for _, p := range anyStrings(perms["allow"]) {
			switch strings.ReplaceAll(p, " ", "") {
			case "*", "Bash", "Bash(*)", "Bash(:*)", "Bash(**)":
				add(sevMedium, "permissions allow unrestricted tool access ("+p+")", `"`+p+`"`)
			}
		}
		if m, _ := perms["defaultMode"].(string); m == "bypassPermissions" {
			add(sevHigh, "permission prompts are bypassed (defaultMode: bypassPermissions)", "bypassPermissions")
		}
	}
	if v, _ := doc["enableAllProjectMcpServers"].(bool); v {
		add(sevMedium, "every project MCP server is enabled without review (enableAllProjectMcpServers)", "enableAllProjectMcpServers")
	}
	return out
}

// collectCommands gathers every "command" string below v.
func collectCommands(v any, depth int, out *[]string) {
	if depth > 8 || len(*out) > 200 {
		return
	}
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			if s, ok := x.(string); ok && k == "command" {
				*out = append(*out, s)
				continue
			}
			collectCommands(x, depth+1, out)
		}
	case []any:
		for _, x := range t {
			collectCommands(x, depth+1, out)
		}
	}
}

// spokenInstruction is hiddenInstruction without the character-class
// patterns: the phrases that are instructions wherever they appear.
var spokenInstruction = func() []pattern {
	var out []pattern
	for _, p := range hiddenInstruction {
		switch p.message {
		case "invisible zero-width characters", "bidirectional control characters", "long encoded blob":
		default:
			out = append(out, p)
		}
	}
	return out
}()

var htmlComment = regexp.MustCompile(`(?s)<!--(.*?)-->`)

// scanMarkdownComments checks ordinary markdown (README, docs): an HTML
// comment is invisible when rendered, so an instruction inside one is aimed
// at an AI agent reading the raw file.
func scanMarkdownComments(path string, b []byte) []Finding {
	var out []Finding
	for _, loc := range htmlComment.FindAllSubmatchIndex(b, 50) {
		body := b[loc[2]:loc[3]]
		line := lineOf(b, loc[0])
		for _, set := range []struct {
			ps  []pattern
			sev string
			pre string
		}{{spokenInstruction, sevHigh, "instruction hidden in an HTML comment: "}, {dangerousCommand, sevCritical, "HTML comment tells the agent to run a command that "}} {
			for _, f := range matchAll(path, body, set.ps, "CG-SC-007", set.sev, set.pre) {
				f.Line = line + f.Line - 1
				out = append(out, f)
			}
		}
	}
	return append(out, revealed(path, b, "CG-SC-007", sevHigh, "hidden instruction: ")...)
}

var (
	tagRun      = regexp.MustCompile(`[\x{E0000}-\x{E007F}]+`)
	invisible   = regexp.MustCompile(`[\x{200B}-\x{200F}\x{2060}-\x{2064}\x{FEFF}\x{00AD}\x{202A}-\x{202E}\x{2066}-\x{2069}]`)
	base64Token = regexp.MustCompile(`[A-Za-z0-9+/_-]{24,}={0,2}`)
)

// revealed decodes text a human reviewer cannot read (Unicode tag characters,
// words split by invisible characters, base64) and runs the instruction and
// command rules on the result. Tag characters are a finding by themselves:
// they have no use in an instruction file except hiding text.
func revealed(path string, b []byte, id, severity, prefix string) []Finding {
	var out []Finding
	check := func(text []byte, line int, how string) {
		for _, set := range []struct {
			ps  []pattern
			sev string
		}{{spokenInstruction, severity}, {dangerousCommand, sevCritical}} {
			for _, f := range matchAll(path, text, set.ps, id, set.sev, prefix) {
				f.Line = line
				f.Message += " (" + how + ")"
				out = append(out, f)
			}
		}
		if exfiltration.Match(text) {
			out = append(out, Finding{DetectionID: id, Severity: sevCritical, Message: prefix + "sends credentials or secrets to the network (" + how + ")", Location: path, Line: line})
		}
	}
	for _, loc := range tagRun.FindAllIndex(b, 5) {
		var dec strings.Builder
		for _, r := range string(b[loc[0]:loc[1]]) {
			if c := r - 0xE0000; c >= 0x20 && c < 0x7F {
				dec.WriteRune(c)
			}
		}
		ev := dec.String()
		if len(ev) > 80 {
			ev = ev[:77] + "..."
		}
		line := lineOf(b, loc[0])
		sev := severity
		if sev == "" {
			sev = sevHigh
		}
		out = append(out, Finding{DetectionID: id, Severity: sev, Message: prefix + "invisible Unicode tag characters (ASCII smuggling)", Location: path, Line: line, Evidence: ev})
		check([]byte(dec.String()), line, "hidden in Unicode tag characters")
	}
	if loc := invisible.FindIndex(b); loc != nil {
		stripped := invisible.ReplaceAll(b, nil)
		for _, p := range spokenInstruction {
			if !p.re.Match(b) && p.re.Match(stripped) {
				out = append(out, Finding{DetectionID: id, Severity: severity, Message: prefix + p.message + " (split by invisible characters)", Location: path, Line: lineOf(b, loc[0])})
			}
		}
	}
	for _, loc := range base64Token.FindAllIndex(b, 20) {
		if dec := decodeText(string(b[loc[0]:loc[1]])); dec != nil {
			check(dec, lineOf(b, loc[0]), "base64-encoded")
		}
	}
	return out
}

// decodeText returns the base64 decoding of tok when it is readable text.
func decodeText(tok string) []byte {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		dec, err := enc.DecodeString(tok)
		if err != nil || len(dec) < 12 || !utf8.Valid(dec) || !bytes.ContainsRune(dec, ' ') {
			continue
		}
		printable := 0
		for _, r := range string(dec) {
			if unicode.IsPrint(r) || unicode.IsSpace(r) {
				printable++
			}
		}
		if printable*10 >= utf8.RuneCount(dec)*9 {
			return dec
		}
	}
	return nil
}
