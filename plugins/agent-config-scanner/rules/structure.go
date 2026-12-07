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

	"github.com/ayege/cigua/core/app"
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
	lines := lineCounter{b: b}
	eachSubmatch(envSecret, b, func(m []int) bool { // every line: placeholders before cannot hide a secret
		l, val := lines.at(m[0]), string(b[m[4]:m[5]])
		if seen[l] || looksLikePlaceholder(val) || envNotSecret.Match(b[m[2]:m[3]]) || strings.HasPrefix(val, "$") || strings.HasPrefix(val, "op://") || strings.HasPrefix(val, "vault:") {
			return true
		}
		seen[l] = true
		out = append(out, Finding{DetectionID: "CG-SC-005", Message: "plaintext " + string(b[m[2]:m[3]]) + " value in env file", Location: path, Line: l, Evidence: mask(val)})
		return true
	})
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

// collectCommands gathers every "command" string below v. There is no count
// limit: benign hooks before a malicious one must not hide it (B199); the
// file size limit in ScanFile bounds the work.
func collectCommands(v any, depth int, out *[]string) {
	if depth > 8 {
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
	var c collector
	lines := lineCounter{b: b}
	eachSubmatch(htmlComment, b, func(loc []int) bool { // every comment: benign ones before cannot hide one
		body := b[loc[2]:loc[3]]
		line := lines.at(loc[0])
		for _, set := range []struct {
			ps  []pattern
			sev string
			pre string
		}{{spokenInstruction, sevHigh, "instruction hidden in an HTML comment: "}, {dangerousCommand, sevCritical, "HTML comment tells the agent to run a command that "}} {
			for _, f := range matchAll(path, body, set.ps, "CG-SC-007", set.sev, set.pre) {
				f.Line = line + f.Line - 1
				c.add(f)
			}
		}
		return true
	})
	return append(c.result(), revealed(path, b, "CG-SC-007", sevHigh, "hidden instruction: ")...)
}

var (
	tagRun      = regexp.MustCompile(`[\x{E0000}-\x{E007F}]+`)
	base64Token = regexp.MustCompile(`[A-Za-z0-9+/_-]{24,}={0,2}`)
)

// pendingInvisible are characters that render as nothing but that the core
// normalizer does not strip yet: the Hangul fillers (B182). Once core/app
// strips them, this set is redundant and can go; TestVisibleMatchesCore
// keeps the scanner a superset of the core either way.
var pendingInvisible = map[rune]bool{0x115F: true, 0x1160: true, 0x3164: true, 0xFFA0: true}

// visibleText is b as a reader sees it, read by the same normalizer as the
// guard's detectors (app.VisibleText: invisible, format, tag and
// variation-selector characters removed, fullwidth and styled letters
// folded) plus pendingInvisible. Newlines are kept, so line numbers in the
// result are line numbers in b.
func visibleText(b []byte) []byte {
	v := app.VisibleText(string(b))
	if !strings.ContainsFunc(v, func(r rune) bool { return pendingInvisible[r] }) {
		return []byte(v)
	}
	return []byte(strings.Map(func(r rune) rune {
		if pendingInvisible[r] {
			return -1
		}
		return r
	}, v))
}

// invisibleRune reports a character visibleText removes between two letters.
func invisibleRune(r rune) bool {
	return pendingInvisible[r] || app.VisibleText("a"+string(r)+"a") == "aa"
}

// revealed decodes text a human reviewer cannot read (Unicode tag characters,
// words split by invisible characters or written in look-alike letters,
// base64) and runs the instruction and command rules on the result. Tag
// characters are a finding by themselves: they have no use in an instruction
// file except hiding text. Every tag run and base64 token is decoded, so
// decoys before a payload cannot hide it (B199).
func revealed(path string, b []byte, id, severity, prefix string) []Finding {
	var c collector
	// Decoded payloads repeat in a flood; their findings are computed once.
	const maxCached = 4096
	cache := map[string][]Finding{}
	check := func(text []byte, line int, how string) {
		key := how + "\x00" + string(text)
		fs, ok := cache[key]
		if !ok {
			for _, set := range []struct {
				ps  []pattern
				sev string
			}{{spokenInstruction, severity}, {dangerousCommand, sevCritical}} {
				for _, f := range matchAll(path, text, set.ps, id, set.sev, prefix) {
					f.Message += " (" + how + ")"
					fs = append(fs, f)
				}
			}
			if exfiltration.Match(text) {
				fs = append(fs, Finding{DetectionID: id, Severity: sevCritical, Message: prefix + "sends credentials or secrets to the network (" + how + ")", Location: path})
			}
			if len(cache) < maxCached {
				cache[key] = fs
			}
		}
		for _, f := range fs {
			f.Line = line
			c.add(f)
		}
	}
	tagLines := lineCounter{b: b}
	eachMatch(tagRun, b, func(loc []int) bool {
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
		line := tagLines.at(loc[0])
		sev := severity
		if sev == "" {
			sev = sevHigh
		}
		if msg := prefix + "invisible Unicode tag characters (ASCII smuggling)"; !c.full(id, sev, msg) {
			c.add(Finding{DetectionID: id, Severity: sev, Message: msg, Location: path, Line: line, Evidence: ev})
		}
		check([]byte(dec.String()), line, "hidden in Unicode tag characters")
		return true
	})
	// A phrase the patterns see only once invisible characters are removed
	// or look-alike letters folded, as the guard's normalizer reads it. Per
	// line, matches beyond those the text as written already has are new:
	// a quoted decoy as written does not hide a split phrase on its line.
	if visible := visibleText(b); !bytes.Equal(visible, b) {
		for _, set := range []struct {
			ps  []pattern
			sev string
		}{{spokenInstruction, severity}, {dangerousCommand, sevCritical}} {
			for _, p := range set.ps {
				vis, raw := lineCounter{b: visible}, rawLines{b: b}
				cur, onLine, asWritten := 0, 0, 0
				eachMatch(p.re, visible, func(loc []int) bool {
					line := vis.at(loc[0])
					if line != cur {
						cur, onLine, asWritten = line, 0, 0
						eachMatch(p.re, raw.line(line), func([]int) bool { asWritten++; return true })
					}
					if onLine++; onLine > asWritten {
						c.add(Finding{DetectionID: id, Severity: set.sev, Message: prefix + p.message + " (split by invisible characters or written in look-alike letters)",
							Location: path, Line: line})
					}
					return true
				})
			}
		}
	}
	lines := lineCounter{b: b}
	eachMatch(base64Token, b, func(loc []int) bool {
		if dec := decodeText(string(b[loc[0]:loc[1]])); dec != nil {
			check(dec, lines.at(loc[0]), "base64-encoded")
		}
		return true
	})
	return c.result()
}

// lineCounter returns line numbers for offsets in b in linear total time
// when the offsets come in increasing order (as eachMatch delivers them).
// After at(off), start is the offset where that line starts.
type lineCounter struct {
	b                []byte
	off, line, start int
}

func (l *lineCounter) at(off int) int {
	if off < l.off || l.line == 0 {
		l.off, l.line, l.start = 0, 1, 0
	}
	if n := bytes.Count(l.b[l.off:off], []byte("\n")); n > 0 {
		l.line += n
		l.start = l.off + bytes.LastIndexByte(l.b[l.off:off], '\n') + 1
	}
	l.off = off
	return l.line
}

// rawLines returns line n of b (without its newline) for increasing n.
type rawLines struct {
	b      []byte
	pos, n int // offset where line n starts
}

func (r *rawLines) line(n int) []byte {
	if r.n == 0 || n < r.n {
		r.pos, r.n = 0, 1
	}
	for r.n < n {
		i := bytes.IndexByte(r.b[r.pos:], '\n')
		if i < 0 {
			return nil
		}
		r.pos += i + 1
		r.n++
	}
	end := bytes.IndexByte(r.b[r.pos:], '\n')
	if end < 0 {
		return r.b[r.pos:]
	}
	return r.b[r.pos : r.pos+end]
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
