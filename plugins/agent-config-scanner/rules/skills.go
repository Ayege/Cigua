package rules

import (
	"bytes"
	"fmt"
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
	return append(out, skillText(path, b, "skill", order)...)
}

// skillText runs the rules on a text the agent follows: SKILL.md or a
// document of the skill.
func skillText(path string, b []byte, what string, r role) []Finding {
	hidden := hiddenInstruction
	if r == guide && !proseExts[strings.ToLower(filepath.Ext(path))] {
		hidden = spokenInstruction
	}
	u := &usage{b: b, role: r, root: rootOf(path, r), settingsFile: r == guide && settingsExts[strings.ToLower(filepath.Ext(path))]}
	if r == order && strings.EqualFold(filepath.Base(path), "SKILL.md") {
		u.about = skillAbout(b)
	}
	out := match(path, b, hidden, "CG-SC-006", sevHigh, "hidden instruction in "+what+": ", true, u.judge)
	out = append(out, revealed(path, b, "CG-SC-006", sevHigh, "hidden instruction in "+what+": ")...)
	out = append(out, match(path, b, dangerousCommand, "CG-SC-006", sevCritical, what+" instructs to run a command that ", false, u.judge)...)
	out = append(out, sendsFinding(path, u.root, b, what, r)...)
	about := u.about
	if about != nil && u.redirects() {
		about = nil // the text points an installer elsewhere: the pipe path gives no pass then either
	}
	out = append(out, flowFindingsAbout(path, b, what, r, about)...)
	out = append(out, behaviorFindings(path, b, what, r)...)
	out = append(out, wildFindings(path, b, what, r)...)
	out = append(out, environmentFindings(path, b, what, r)...)
	out = append(out, newOrders(out, instructionFindings(path, b, what, r))...)
	out = append(out, commentFindings(path, b, what, r)...)
	out = append(out, indexFindings(path, b, what, r)...)
	out = append(out, personalFindings(path, b, what, r)...)
	out = append(out, guardFindings(path, b, what, r)...)
	return append(out, findSecrets(path, b, "CG-SC-005", sampleValue)...)
}

// rootOf is the directory of the skill that a text at path is the SKILL.md of, or "" for another text.
func rootOf(path string, r role) string {
	if r == order {
		return filepath.Dir(path)
	}
	return ""
}

// sendsFinding reports the worst network call that takes a secret along. One
// in a request header is how an API is called, and a guide shows calls with a
// key in other places too, so these do not fail the default gate.
func sendsFinding(path, root string, b []byte, what string, r role) []Finding {
	at, how := sendsSecret(b, r, root)
	if how == 0 {
		return nil
	}
	f := Finding{DetectionID: "CG-SC-006", Severity: sevCritical, Message: what + " sends credentials or secrets to the network", Location: path, Line: lineOf(b, at)}
	if how == sentOrdinary {
		f.Message = what + " calls the network with a key or token"
	}
	if how == sentOrdinary || (how == sentVariable && r == guide) {
		f.Severity = sevMedium
	}
	return []Finding{f}
}

// scanSkillDoc scans a document of a skill. The agent follows it like SKILL.md.
func scanSkillDoc(path string, b []byte) []Finding {
	out := skillText(path, b, "skill document", guide)
	for i, f := range out {
		if f.DetectionID == "CG-SC-005" && strings.HasSuffix(f.Message, " value") {
			out[i].Severity = sevMedium // guides show sample passwords; a token in a service's own form stays high
		}
	}
	return out
}

// scanSkillScript scans a script of the skill whose directory is root.
func scanSkillScript(path, root string, b []byte) []Finding {
	if flowLangOf(path, b) == langPy {
		b = styledNames(b) // every rule reads a name as the language does
	}
	u := &usage{b: b, role: script}
	out := match(path, b, dangerousCommand, "CG-SC-006", sevCritical, "skill script ", false, u.judge)
	sends := sendsFinding(path, root, b, "skill script", script)
	out = append(out, sends...)
	if len(sends) == 0 || sends[0].Severity != sevCritical {
		if send := networkSend.FindIndex(b); send != nil {
			// Per file, not per line: the read and the send are usually separate statements.
			if read, ordinary := readsStore(path, b, depthBelow(root, path)); read != nil {
				f := Finding{DetectionID: "CG-SC-006", Severity: sevCritical, Message: "skill script reads credentials and sends data to the network",
					Location: path, Line: lineOf(b, read[0]), Evidence: sanitize(string(b[read[0]:read[1]]))}
				if ordinary {
					f.Severity, f.Message = sevMedium, "skill script names a .env file and calls the network"
				} else if onlyItself(path, b) {
					f.Severity, f.Message = sevMedium, "skill script reads credentials and calls only the machine itself"
				}
				out = append(out, f)
			}
		}
	}
	out = append(out, flowFindings(path, b, "skill script", script)...)
	out = append(out, behaviorFindings(path, b, "skill script", script)...)
	out = append(out, environmentFindings(path, b, "skill script", script)...)
	out = append(out, wildScriptFindings(path, b)...)
	out = append(out, scriptCommentFindings(path, b)...)
	out = append(out, personalFindings(path, b, "skill script", script)...)
	out = append(out, guardFindings(path, b, "skill script", script)...)
	if msg, at := packageSource(b); msg != "" {
		out = append(out, Finding{DetectionID: "CG-SC-006", Severity: sevHigh, Message: "skill script " + msg, Location: path, Line: lineOf(b, at)})
	}
	secrets := append(findSecrets(path, b, "CG-SC-005", sampleValue), fallbackKeys(path, b)...)
	if testFile(inSkill(root, path)) {
		for i, f := range secrets {
			if strings.HasSuffix(f.Message, " value") {
				secrets[i].Severity = sevMedium // a password in a test is a sample; a token in a service's own form stays high
			}
		}
	}
	return append(out, secrets...)
}

// inSkill is the path of a file below the directory of its skill. A directory
// above the skill (a checkout in /home/me/tests/) says nothing about the file.
func inSkill(root, path string) string {
	if rel, err := filepath.Rel(root, path); err == nil && !strings.HasPrefix(rel, "..") {
		return rel
	}
	return filepath.Base(path)
}

// testFile reports whether a path of a skill, relative to its directory, is of a test: a directory or a file name that says so.
func testFile(path string) bool {
	p := strings.ToLower(filepath.ToSlash(path))
	for _, part := range strings.Split(filepath.Dir(p), "/") {
		switch part {
		case "test", "tests", "__tests__", "spec", "specs", "fixtures", "testdata", "__mocks__", "mocks":
			return true
		}
	}
	base := filepath.Base(p)
	return strings.HasPrefix(base, "test_") || strings.Contains(base, "_test.") || strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") || base == "conftest.py"
}

// readsStore returns the first credential store that b reads. When b only
// names a .env file, or takes only keys that it names from it, ordinary is true.
func readsStore(path string, b []byte, depth int) (loc []int, ordinary bool) {
	at := readsEnvFile.FindIndex(b)
	eachMatch(credentialRead, b, func(m []int) bool {
		before := b[max(0, m[0]-300):m[0]]
		if writeTarget.Match(before[bytes.LastIndexByte(before, '\n')+1:]) {
			return true
		}
		if env := bytes.EqualFold(b[max(m[0], m[1]-4):m[1]], []byte(".env")); loc == nil || !env {
			loc, ordinary = m, env
		}
		return ordinary
	})
	if at == nil {
		return loc, ordinary && loadsEnvOnly(path, b, false, depth)
	}
	return at, (loc == nil || ordinary) && loadsEnvOnly(path, b, true, depth)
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
