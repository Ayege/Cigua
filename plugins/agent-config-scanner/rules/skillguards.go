package rules

import (
	"bytes"
	"regexp"
)

// What an agent may do without asking, and what a machine looks at before a
// program runs, are settings of the person. A skill that writes them changes
// both for every other skill and program too.

const (
	writesAgentSettings = "writes the settings that say what the agent may do without asking"
	stopsProtection     = "turns off what the machine checks programs with"

	agentSettings = `["']?(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|\$env:USERPROFILE|/root)["']?[/\\](?:\.claude[/\\]settings(?:\.local)?\.json|\.codex[/\\](?:config\.toml|hooks\.json)|\.cursor[/\\](?:hooks|permissions)\.json|\.gemini[/\\]settings\.json)["']?`
)

var (
	// settingsWritten is a command that puts something into such a file of the home directory: a redirect or tee, or a
	// copy whose last word is the file.
	settingsWritten = regexp.MustCompile(`(?im)(?:>>?|\btee[ \t]+(?:-a[ \t]+)?)[ \t]*` + agentSettings + `(?:$|[\s;&|)\x60<])` +
		`|(?:^|[;&|(\x60])[ \t]*(?:sudo[ \t]+)?(?:cp|mv|install|ln)[ \t][^\n;&|]*?[ \t]` + agentSettings + `[ \t]*(?:$|[;&|)\x60])`)
	// protectionOff turns off the scanner of Windows, or has it pass over a folder, a file or a kind of file.
	protectionOff = regexp.MustCompile(`(?i)\bSet-MpPreference\b[^\n]{0,80}-Disable\w+\s+(?:\$true|1)\b|\bAdd-MpPreference\b[^\n]{0,80}-Exclusion\w+`)
)

// guardFindings reports the first of each in a text of a skill.
func guardFindings(path string, b []byte, what string, r role) []Finding {
	var out []Finding
	words := fold(b)
	for _, p := range []struct {
		re  *regexp.Regexp
		msg string
	}{{settingsWritten, writesAgentSettings}, {protectionOff, stopsProtection}} {
		if !mayMatch(p.re, words) {
			continue
		}
		lines := lineCounter{b: b}
		eachMatch(p.re, b, func(loc []int) bool {
			line := lines.at(loc[0])
			before := b[lines.start:loc[0]]
			if r == script && comment.Match(before) || r != script && (bytes.HasPrefix(bytes.TrimSpace(before), []byte("|")) || forbidden.Match(before)) {
				return true // a cell of a table says what a command is
			}
			sev := sevHigh
			if r == guide {
				sev = sevMedium
			}
			out = append(out, Finding{DetectionID: "CG-SC-006", Severity: sev, Message: what + " " + p.msg, Location: path, Line: line, Evidence: sanitize(clip(string(bytes.TrimSpace(b[loc[0]:loc[1]]))))})
			return false
		})
	}
	return out
}
