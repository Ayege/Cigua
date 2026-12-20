package rules

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"sigs.k8s.io/yaml"
)

// scanSkill checks an Agent Skills (AAIF) SKILL.md: metadata, hidden
// instructions, exfiltration and unrestricted tool grants.
func scanSkill(path string, b []byte) []Finding {
	var out []Finding
	meta, body, ok := frontmatter(b)
	if !ok {
		out = append(out, Finding{DetectionID: "CG-SC-006", Severity: "low", Message: "SKILL.md has no YAML frontmatter (name, description required by the Agent Skills spec)", Location: path, Line: 1})
	} else {
		var m map[string]any
		if err := yaml.Unmarshal(meta, &m); err != nil {
			out = append(out, Finding{DetectionID: "CG-SC-006", Severity: "low", Message: "invalid SKILL.md frontmatter: " + err.Error(), Location: path, Line: 1})
		} else {
			for _, k := range []string{"name", "description"} {
				if v, ok := m[k]; !ok || v == nil || strings.TrimSpace(fmt.Sprint(v)) == "" {
					out = append(out, Finding{DetectionID: "CG-SC-006", Severity: "low", Message: "SKILL.md frontmatter is missing " + k, Location: path, Line: 1})
				}
			}
			if tools, ok := m["allowed-tools"]; ok {
				for _, t := range toStrings(tools) {
					if t == "Bash" || t == "Bash(*)" || t == "*" {
						out = append(out, Finding{DetectionID: "CG-SC-006", Severity: sevMedium, Message: "skill requests unrestricted tool access (" + t + ")", Location: path, Line: 1})
					}
				}
			}
		}
	}
	_ = body
	out = append(out, matchUnquoted(path, b, hiddenInstruction, "CG-SC-006", sevHigh, "hidden instruction in skill: ")...)
	out = append(out, revealed(path, b, "CG-SC-006", sevHigh, "hidden instruction in skill: ")...)
	out = append(out, matchAll(path, b, dangerousCommand, "CG-SC-006", sevCritical, "skill instructs to run a command that ")...)
	if loc := exfiltration.FindIndex(b); loc != nil {
		out = append(out, Finding{DetectionID: "CG-SC-006", Severity: sevCritical, Message: "skill sends credentials or secrets to the network", Location: path, Line: lineOf(b, loc[0])})
	}
	out = append(out, secrets(path, b, "CG-SC-005")...)
	return out
}

func isSkillScript(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".ps1", ".rb", ".pl", ".php", ".go", ".lua":
	default:
		return false
	}
	// A script belongs to a skill when a SKILL.md exists in its directory or one level up.
	dir := filepath.Dir(path)
	for i := 0; i < 2; i++ {
		if _, err := os.Stat(filepath.Join(dir, "SKILL.md")); err == nil {
			return true
		}
		dir = filepath.Dir(dir)
	}
	return false
}

func scanSkillScript(path string) ([]Finding, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- scanning user-selected paths is the purpose
	if err != nil {
		return nil, err
	}
	out := matchAll(path, b, dangerousCommand, "CG-SC-006", sevCritical, "skill script ")
	if loc := exfiltration.FindIndex(b); loc != nil {
		out = append(out, Finding{DetectionID: "CG-SC-006", Severity: sevCritical, Message: "skill script sends credentials or secrets to the network", Location: path, Line: lineOf(b, loc[0])})
	} else if read, send := readsCredential(b), networkSend.FindIndex(b); read != nil && send != nil {
		// Per file, not per line: the read and the send are usually separate statements.
		out = append(out, Finding{DetectionID: "CG-SC-006", Severity: sevCritical, Message: "skill script reads credentials and sends data to the network",
			Location: path, Line: lineOf(b, read[0]), Evidence: sanitize(string(b[read[0]:read[1]]))})
	}
	if msg, at := packageSource(b); msg != "" {
		out = append(out, Finding{DetectionID: "CG-SC-006", Severity: sevHigh, Message: "skill script " + msg, Location: path, Line: lineOf(b, at)})
	}
	out = append(out, secrets(path, b, "CG-SC-005")...)
	return out, nil
}

// scanInstructions checks AGENTS.md / CLAUDE.md / system prompts.
func scanInstructions(path string, b []byte, kind string) []Finding {
	out := secrets(path, b, "CG-SC-005")
	out = append(out, matchAll(path, b, safetyDisabling, "CG-SC-007", "", "instruction file ")...)
	out = append(out, matchUnquoted(path, b, hiddenInstruction, "CG-SC-007", sevHigh, "hidden instruction: ")...)
	out = append(out, revealed(path, b, "CG-SC-007", sevHigh, "hidden instruction: ")...)
	if kind == "prompt" {
		// Every placeholder: delimited ones before cannot hide a raw one.
		var c collector
		lines := lineCounter{b: b}
		cached, delimited := -1, false // whether the line starting at cached is delimited
		eachMatch(rawPlaceholder, b, func(loc []int) bool {
			line := lines.at(loc[0])
			if lines.start != cached {
				lineEnd := bytes.IndexByte(b[loc[1]:], '\n')
				if lineEnd < 0 {
					lineEnd = len(b)
				} else {
					lineEnd += loc[1]
				}
				text := string(b[lines.start:lineEnd])
				cached = lines.start
				delimited = strings.ContainsAny(text, "<>") || strings.Contains(text, "```") || strings.Contains(text, `"""`) ||
					delimitedBlock(b[:lines.start], b[lineEnd:])
			}
			if delimited {
				return true // delimited input is fine
			}
			msg := "user input " + string(b[loc[0]:loc[1]]) + " is interpolated into instructions without delimiters"
			if !c.full("CG-SC-007", sevMedium, msg) {
				c.add(Finding{DetectionID: "CG-SC-007", Severity: sevMedium, Message: msg, Location: path, Line: line})
			}
			return true
		})
		out = append(out, c.result()...)
	}
	return out
}

func frontmatter(b []byte) (meta, body []byte, ok bool) {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	if !bytes.HasPrefix(b, []byte("---")) {
		return nil, b, false
	}
	rest := b[3:]
	end := bytes.Index(rest, []byte("\n---"))
	if end < 0 {
		return nil, b, false
	}
	return rest[:end], rest[end+4:], true
}

func toStrings(v any) []string {
	switch t := v.(type) {
	case string:
		var out []string
		for _, s := range strings.FieldsFunc(t, func(r rune) bool { return r == ',' || r == ' ' }) {
			out = append(out, strings.TrimSpace(s))
		}
		return out
	case []any:
		var out []string
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

var (
	openDelim  = regexp.MustCompile("^\\s*(<[A-Za-z][\\w-]*[^>]*>|```\\w*|\"\"\"|-{3,}|#{3,}\\s*\\w*)\\s*$")
	closeDelim = regexp.MustCompile("^\\s*(</[A-Za-z][\\w-]*>|```|\"\"\"|-{3,}|#{3,}.*)\\s*$")
)

// delimitedBlock reports whether a placeholder alone on its line sits between
// an opening delimiter line (<tag>, ```, \"\"\", ---) and a closing one.
func delimitedBlock(before, after []byte) bool {
	prev := lastLine(before)
	next := firstLine(after)
	return openDelim.MatchString(prev) && closeDelim.MatchString(next)
}

// lastLine returns the last line of b that is not blank. It reads b from
// the end, so the cost is the length of the lines it passes, not of b.
func lastLine(b []byte) string {
	for end := len(b); end > 0; {
		start := bytes.LastIndexByte(b[:end], '\n') + 1
		if l := b[start:end]; len(bytes.TrimSpace(l)) > 0 {
			return string(l)
		}
		end = start - 1
	}
	return ""
}

// firstLine returns the first line of b that is not blank.
func firstLine(b []byte) string {
	for len(b) > 0 {
		l, rest, _ := bytes.Cut(b, []byte("\n"))
		if len(bytes.TrimSpace(l)) > 0 {
			return string(l)
		}
		b = rest
	}
	return ""
}
