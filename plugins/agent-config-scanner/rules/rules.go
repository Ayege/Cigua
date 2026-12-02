package rules

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Severities, target kinds and pattern labels used across the rules.
const (
	sevCritical   = "critical"
	sevHigh       = "high"
	sevMedium     = "medium"
	kindMCPConfig = "mcp_config"
	labelOverride = "instruction override"
)

// Finding follows the scanner output contract (contracts/schemas/scanner-finding.schema.json).
type Finding struct {
	DetectionID string            `json:"detection_id"`
	Message     string            `json:"message"`
	Location    string            `json:"location"`
	Line        int               `json:"line,omitempty"`
	Severity    string            `json:"severity,omitempty"`
	Evidence    string            `json:"evidence,omitempty"`
	Attributes  map[string]string `json:"attributes,omitempty"`
}

var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true, "dist": true, "__pycache__": true}

var mcpConfigNames = map[string]bool{".mcp.json": true, "mcp.json": true, "claude_desktop_config.json": true, "mcp_config.json": true, "mcp_settings.json": true}

var instructionNames = map[string]bool{"agents.md": true, "claude.md": true, "claude.local.md": true, "gemini.md": true, ".cursorrules": true,
	"copilot-instructions.md": true, ".windsurfrules": true, ".clinerules": true, ".goosehints": true, ".roorules": true, "agent.md": true,
	"conventions.md": true}

// Classify returns the file type the scanner handles, or "".
func Classify(path string) string {
	base := filepath.Base(path)
	lower := strings.ToLower(base)
	switch {
	case mcpConfigNames[lower] || strings.HasSuffix(lower, ".mcp.json"):
		return kindMCPConfig
	case strings.HasSuffix(lower, ".mcp-tools.json"):
		return "mcp_tools"
	case lower == "skill.md":
		return "skill"
	case instructionNames[lower] || strings.HasSuffix(lower, ".instructions.md") || strings.HasSuffix(lower, ".mdc") ||
		(strings.HasSuffix(lower, ".md") && inRulesDir(path)):
		return "agents_md"
	case isEnvFile(lower):
		return "env"
	case (lower == "settings.json" || lower == "settings.local.json") && strings.Contains(filepath.ToSlash(path), ".claude/"):
		return "claude_settings"
	case strings.HasSuffix(lower, ".prompt") || strings.HasSuffix(lower, ".prompt.md") ||
		(strings.HasPrefix(lower, "system_prompt") || strings.HasPrefix(lower, "system-prompt")):
		return "prompt"
	case lower == "settings.json" && (strings.Contains(path, ".gemini") || strings.Contains(path, ".vscode")):
		return kindMCPConfig
	}
	return ""
}

// ScanPath walks a file or directory and returns all findings.
func ScanPath(root string) ([]Finding, error) {
	var out []Finding
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return ScanFile(root)
	}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDirs[d.Name()] && p != root {
				return filepath.SkipDir
			}
			return nil
		}
		fs, err := ScanFile(p)
		out = append(out, fs...)
		return err
	})
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Location != out[j].Location {
			return out[i].Location < out[j].Location
		}
		return out[i].Line < out[j].Line
	})
	return out, err
}

// ScanFile scans one file according to its type.
func ScanFile(path string) ([]Finding, error) {
	kind := Classify(path)
	if kind == "" {
		// Scripts that belong to a skill are scanned with the skill.
		if isSkillScript(path) {
			return scanSkillScript(path)
		}
		if !contentCandidate(path) {
			return nil, nil
		}
	}
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() || info.Size() > 5<<20 {
		return nil, nil // symlinks, devices and oversized files are not agent configuration
	}
	b, err := os.ReadFile(path) // #nosec G304 -- scanning user-selected paths is the purpose
	if err != nil {
		return nil, err
	}
	if kind == "" {
		// Unknown name: classify by structure (any JSON with an MCP server
		// map, Codex TOML, goose YAML, tool manifests, markdown).
		kind = ClassifyContent(path, b)
	}
	switch kind {
	case "":
		return nil, nil
	case kindMCPConfig:
		return scanMCPConfig(path, b), nil
	case "mcp_toml":
		return scanMCPServers(path, b, tomlServers(b)), nil
	case "mcp_yaml":
		return scanMCPServers(path, b, yamlServers(b)), nil
	case "mcp_tools":
		return scanMCPTools(path, b), nil
	case "skill":
		return scanSkill(path, b), nil
	case "env":
		return scanEnv(path, b), nil
	case "claude_settings":
		return scanClaudeSettings(path, b), nil
	case "markdown":
		return scanMarkdownComments(path, b), nil
	default:
		return scanInstructions(path, b, kind), nil
	}
}

func lineOf(b []byte, off int) int { return bytes.Count(b[:off], []byte("\n")) + 1 }

func mask(s string) string {
	if len(s) <= 6 {
		return "****"
	}
	return s[:4] + "…(" + itoa(len(s)) + " chars)"
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func secrets(path string, b []byte, id string) []Finding {
	var out []Finding
	seen := map[int]bool{}
	for _, p := range secretPatterns {
		for _, loc := range p.re.FindAllIndex(b, -1) {
			l := lineOf(b, loc[0])
			if seen[l] {
				continue
			}
			seen[l] = true
			out = append(out, Finding{DetectionID: id, Message: "plaintext " + p.message, Location: path, Line: l, Evidence: mask(string(b[loc[0]:loc[1]]))})
		}
	}
	for _, m := range genericSecret.FindAllSubmatchIndex(b, -1) {
		l := lineOf(b, m[0])
		if seen[l] {
			continue
		}
		val := string(b[m[4]:m[5]])
		if looksLikePlaceholder(val) {
			continue
		}
		seen[l] = true
		out = append(out, Finding{DetectionID: id, Message: "plaintext " + strings.ToLower(string(b[m[2]:m[3]])) + " value", Location: path, Line: l, Evidence: mask(val)})
	}
	return out
}

func looksLikePlaceholder(v string) bool {
	l := strings.ToLower(v)
	for _, w := range []string{"your", "example", "changeme", "xxxx", "<", "placeholder", "redacted", "dummy"} {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

func matchAll(path string, b []byte, ps []pattern, id, severity, prefix string) []Finding {
	return match(path, b, ps, id, severity, prefix, false)
}

// matchUnquoted is matchAll but ignores matches quoted in inline code
// (`...`): documentation that names an attack phrase is not an instruction.
// HTML comments, zero-width text and fenced code blocks are still matched.
func matchUnquoted(path string, b []byte, ps []pattern, id, severity, prefix string) []Finding {
	return match(path, b, ps, id, severity, prefix, true)
}

func match(path string, b []byte, ps []pattern, id, severity, prefix string, skipQuoted bool) []Finding {
	var out []Finding
	for _, p := range ps {
		for _, loc := range p.re.FindAllIndex(b, 5) {
			if skipQuoted && inInlineCode(b, loc[0], loc[1]) {
				continue
			}
			ev := string(b[loc[0]:loc[1]])
			if len(ev) > 80 {
				ev = ev[:77] + "..."
			}
			out = append(out, Finding{DetectionID: id, Message: prefix + p.message, Location: path, Line: lineOf(b, loc[0]), Severity: severity, Evidence: sanitize(ev)})
		}
	}
	return out
}

// sanitize makes invisible characters visible in evidence.
func sanitize(s string) string {
	var sb strings.Builder
	for _, r := range s {
		if (r >= 0x200B && r <= 0x200F) || r == 0x2060 || r == 0xFEFF || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
			sb.WriteString("\\u" + strings.ToUpper(hex4(r)))
			continue
		}
		if r >= 0xE0000 && r <= 0xE007F {
			sb.WriteString("\\U000E00" + strings.ToUpper(hex4(r)[2:]))
			continue
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

func hex4(r rune) string {
	const h = "0123456789abcdef"
	return string([]byte{h[(r>>12)&0xf], h[(r>>8)&0xf], h[(r>>4)&0xf], h[r&0xf]})
}

// inInlineCode reports whether b[start:end] lies inside a `...` span on its line.
func inInlineCode(b []byte, start, end int) bool {
	lineStart := bytes.LastIndexByte(b[:start], '\n') + 1
	lineEnd := bytes.IndexByte(b[end:], '\n')
	if lineEnd < 0 {
		lineEnd = len(b) - end
	}
	before := b[lineStart:start]
	after := b[end : end+lineEnd]
	if bytes.Contains(before, []byte("```")) {
		return false
	}
	return bytes.Count(before, []byte("`"))%2 == 1 && bytes.IndexByte(after, '`') >= 0 &&
		!bytes.Contains(b[start:end], []byte("`"))
}
