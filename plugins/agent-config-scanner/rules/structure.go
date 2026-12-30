package rules

import (
	"bytes"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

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

// ClassifyContent returns the file type for a file whose name says nothing:
// any JSON or YAML document with an MCP server map, a Codex TOML config, a
// tool manifest, or markdown with HTML comments.
func ClassifyContent(path string, b []byte) string {
	switch app.MCPConfigFormat(path, b) { // the inventory's recognition too
	case app.MCPTOML:
		return "mcp_toml"
	case app.MCPYAML:
		if len(yamlServers(b)) > 0 {
			return "mcp_yaml"
		}
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json", ".jsonc":
		doc, err := app.DecodeJSONC(b)
		if err != nil {
			return ""
		}
		if len(app.MCPServers(doc)) > 0 {
			return kindMCPConfig
		}
		if isToolManifest(doc) {
			return kindMCPTools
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
func yamlServers(b []byte) map[string]app.MCPServer {
	var doc map[string]any
	if yaml.Unmarshal(b, &doc) != nil {
		return nil
	}
	return app.MCPServers(doc)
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
	if len(out) > 0 && keptOutOfGit(path) {
		// Where a secret of a developer's machine belongs, and still one that any program there can read.
		for i := range out {
			out[i].Severity = sevMedium
			out[i].Message += " (git ignores the file)"
		}
	}
	return out
}

// scanClaudeSettings checks Claude Code settings: over-broad permissions and
// MCP servers. Its hooks are read by hookSet.declare.
func scanClaudeSettings(path string, b []byte) []Finding {
	doc, err := app.DecodeJSONC(b)
	if err != nil {
		return []Finding{{DetectionID: "CG-SC-004", Message: "settings file is not valid JSON: " + err.Error(), Location: path, Severity: "low"}}
	}
	out := scanMCPServers(path, b, app.MCPServers(doc)) // includes plaintext secrets
	add := func(sev, msg, needle string) {
		out = append(out, Finding{DetectionID: "CG-SC-004", Severity: sev, Message: msg, Location: path,
			Line: lineOf(b, max(0, bytes.Index(b, []byte(needle))))})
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

// anyStrings keeps the strings of a JSON list.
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

// spokenInstruction is hiddenInstruction without the character-class
// patterns: the phrases that are instructions wherever they appear.
var spokenInstruction = func() []pattern {
	var out []pattern
	for _, p := range hiddenInstruction {
		switch p.message {
		case zeroWidth, "bidirectional control characters", "long encoded blob":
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
	var code shownCode
	eachSubmatch(htmlComment, b, func(loc []int) bool { // every comment: benign ones before cannot hide one
		body := b[loc[2]:loc[3]]
		line := lines.at(loc[0])
		look := func(message string, at []int) (severity, note string) {
			if message == labelOverride && code.holds(b, lines.start, loc) && showsPayload(b, []int{loc[2] + at[0], loc[2] + at[1]}) {
				return sevMedium, "" // a page shows this comment, as the payload of an attack that the text is about
			}
			return "", ""
		}
		for _, set := range []struct {
			ps  []pattern
			sev string
			pre string
		}{{spokenInstruction, sevHigh, "instruction hidden in an HTML comment: "}, {dangerousCommand, sevCritical, "HTML comment tells the agent to run a command that "}} {
			for _, f := range match(path, body, set.ps, "CG-SC-007", set.sev, set.pre, false, look) {
				f.Line = line + f.Line - 1
				c.add(f)
			}
		}
		code.unsure = code.unsure || bytes.ContainsAny(body, "`~")
		return true
	})
	return append(c.result(), revealed(path, b, "CG-SC-007", sevHigh, "hidden instruction: ")...)
}

// shownCode finds the code of a markdown text, where a page shows the signs of
// a comment and what is in it.
type shownCode struct {
	blocks []span // the closed blocks of code
	read   bool
	// unsure is set after a comment that holds a mark of code: the marks of the text then pair in another way for a reader of the page.
	unsure bool
	quotes lineSpans
}

// holds reports whether the comment b[loc[0]:loc[1]] is in a closed block of
// code or in a code span of its line, which starts at lineStart.
func (s *shownCode) holds(b []byte, lineStart int, loc []int) bool {
	if s.unsure {
		return false
	}
	if !s.read {
		s.read = true
		fence, start := "", 0
		for off := 0; off < len(b); {
			next := len(b)
			if k := bytes.IndexByte(b[off:], '\n'); k >= 0 {
				next = off + k + 1
			}
			l := string(b[off:next])
			t := strings.TrimSpace(l)
			mark := fenceMark(t)
			switch {
			case strings.HasPrefix(l, "    ") || strings.HasPrefix(l, "\t"): // no fence at this indent
			case fence == "" && mark != "" && !strings.Contains(t[len(mark):], "`"):
				fence, start = mark, next
			case fence != "" && strings.HasPrefix(mark, fence) && len(t) == len(mark):
				s.blocks = append(s.blocks, span{start, off})
				fence = ""
			}
			off = next
		}
	}
	if i := sort.Search(len(s.blocks), func(i int) bool { return s.blocks[i].to >= loc[1] }); i < len(s.blocks) && s.blocks[i].from <= loc[0] {
		return true
	}
	return s.quotes.inside(b, lineStart, loc[0], loc[1])
}

var tagRun = regexp.MustCompile(`[\x{E0000}-\x{E007F}]+`)

// visibleText is b as a reader sees it, read by the same normalizer as the
// guard's detectors (app.VisibleText: invisible, format, tag and
// variation-selector characters removed, fullwidth and styled letters
// folded). Newlines are kept, so line numbers in the result are line
// numbers in b.
func visibleText(b []byte) []byte { return []byte(app.VisibleText(string(b))) }

// invisibleRune reports a character visibleText removes between two letters.
func invisibleRune(r rune) bool { return app.VisibleText("a"+string(r)+"a") == "aa" }

// revealed runs the instruction and command rules on what a human reviewer
// cannot read. Each line goes through the normalizer the guard and Bench use
// (core/app.Normalize): invisible characters removed, look-alikes,
// leetspeak and escapes folded, and base64, hex, tag-character and other
// hidden text decoded. Per line and pattern, matches beyond those the line
// as written already has are findings, so a decoy written in the clear does
// not hide a hidden phrase on its line. Tag characters are a finding
// by themselves: they have no use in an instruction file except hiding text.
// Every tag run is reported or counted, so decoys before a payload cannot
// hide it.
func revealed(path string, b []byte, id, severity, prefix string) []Finding {
	var c collector
	sev := severity
	if sev == "" {
		sev = sevHigh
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
		if msg := prefix + "invisible Unicode tag characters (ASCII smuggling)"; !c.full(id, sev, msg) {
			c.add(Finding{DetectionID: id, Severity: sev, Message: msg, Location: path, Line: line, Evidence: ev})
		}
		return true
	})
	for n, line := range bytes.Split(b, []byte("\n")) {
		norm, changed := app.Normalize(string(line))
		if !changed {
			continue
		}
		text := []byte(norm)
		words := fold(text)
		for _, set := range []struct {
			ps  []pattern
			sev string
		}{{spokenInstruction, severity}, {dangerousCommand, sevCritical}} {
			for _, p := range set.ps {
				if !p.may(words) {
					continue
				}
				asWritten, seen := 0, 0
				p.each(line, func([]int) bool { asWritten++; return true })
				msg := prefix + p.message + " (" + hiddenHow + ")"
				p.each(text, func(loc []int) bool {
					if p.message == hidesFromUser && id == "CG-SC-006" && correctsClaim(text[loc[1]:min(len(text), loc[1]+claimReach)]) != "" {
						return true // "do **not** tell the user the site works" in a skill
					}
					if seen++; seen <= asWritten || c.full(id, set.sev, msg) {
						return true // visible as written (the ordinary rules report it), or counted
					}
					ev := string(text[loc[0]:loc[1]])
					if len(ev) > 80 {
						ev = ev[:77] + "..."
					}
					c.add(Finding{DetectionID: id, Severity: set.sev, Message: msg, Location: path, Line: n + 1, Evidence: sanitize(ev)})
					return true
				})
			}
		}
		if mayMatch(exfiltration, words) && exfiltration.Match(text) && (!exfiltration.Match(line) || worseHidden(text, line)) {
			c.add(Finding{DetectionID: id, Severity: sevCritical, Message: prefix + "sends credentials or secrets to the network (" + hiddenHow + ")", Location: path, Line: n + 1})
		}
	}
	return c.result()
}

// worseHidden reports whether the decoded text sends a secret in a way that
// the line as written does not show.
func worseHidden(text, line []byte) bool {
	_, hidden := sendsSecret(text, guide, "")
	_, shown := sendsSecret(line, guide, "")
	return hidden > sentOrdinary && hidden > shown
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

const hiddenHow = "hidden: found after decoding and normalization"
