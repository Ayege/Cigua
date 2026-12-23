package rules

import (
	"regexp"
	"strings"
)

// A batch file of Windows (.cmd, .bat, and a block of code that is marked bat, batch or cmd) is read by the flow
// rules as PowerShell is, which knows the same programs and the same paths: certutil -urlcache, curl, a file that
// is started by its name, start, cmd /c, powershell -c. batchScript writes each line of the file as the statements
// of PowerShell that say the same, on the same line, so that a finding names the line of the file.
//
// What it rewrites: a line that ends in ^ goes on with the next one; @ before a command, a comment (rem, ::) and a
// label are dropped; the commands of a line are parted at &, && and ||; %NAME% and !NAME! are the variable NAME and
// %~dp0 is the folder of the script; set NAME=value sets it; call FILE and a file that is named as the command are
// the run of that file; start runs its first word that is no option and no title; bitsadmin /transfer is a download
// to its last word; and the words before the command of if and for are dropped.

var (
	batchVar    = regexp.MustCompile(`%([A-Za-z_]\w*)%|!([A-Za-z_]\w*)!`)
	batchSelf   = regexp.MustCompile(`(?i)%~[a-z]*0`)
	batchSet    = regexp.MustCompile(`(?i)^set\s+"?([A-Za-z_]\w*)=([^"]*)"?\s*$`)
	batchIf     = regexp.MustCompile(`(?i)^if\s+(?:/i\s+)?(?:not\s+)?(?:exist\s+(?:"[^"]*"|\S+)|errorlevel\s+\d+|defined\s+\S+|(?:"[^"]*"|\S+)\s*(?:==|\s(?:equ|neq|lss|leq|gtr|geq)\s)\s*(?:"[^"]*"|\S+))\s*`)
	batchFor    = regexp.MustCompile(`(?i)^for\s+.*?\sdo\s+`)
	batchFile   = regexp.MustCompile(`(?i)(?:[\\/]|\.(?:exe|bat|cmd|com|scr|msi|ps1|vbs|js|hta)"?$)`)
	batchRemark = regexp.MustCompile(`(?i)^(?:rem(?:\s|$)|::|:[A-Za-z_])`)
)

// batchScript is the text of a batch file as statements of PowerShell, line for line.
func batchScript(text []byte) []byte {
	lines := strings.Split(string(text), "\n")
	out := make([]string, len(lines))
	for i := 0; i < len(lines); i++ {
		line, at := strings.TrimRight(lines[i], "\r \t"), i
		if strings.HasSuffix(line, "^") && i+1 < len(lines) {
			var joined strings.Builder // one copy of each line, however many go on
			for strings.HasSuffix(line, "^") && i+1 < len(lines) {
				joined.WriteString(strings.TrimSuffix(line, "^"))
				joined.WriteByte(' ')
				i++
				line = strings.TrimSpace(lines[i])
			}
			joined.WriteString(line)
			line = joined.String()
		}
		var stmts []string
		for _, part := range batchParts(line) {
			if s := batchCommand(part); s != "" {
				stmts = append(stmts, s)
			}
		}
		out[at] = strings.Join(stmts, "; ")
	}
	return []byte(strings.Join(out, "\n"))
}

// batchParts cuts a line of a batch file at &, && and || outside double quotes.
func batchParts(line string) []string {
	var out []string
	quoted, from := false, 0
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case c == '"':
			quoted = !quoted
		case c == '^' && !quoted:
			i++ // ^& is the sign itself
		case !quoted && (c == '&' || (c == '|' && i+1 < len(line) && line[i+1] == '|')):
			out = append(out, line[from:i])
			if i+1 < len(line) && line[i+1] == c {
				i++
			}
			from = i + 1
		}
	}
	return append(out, line[from:])
}

// batchCommand is one command of a batch file as a statement of PowerShell.
func batchCommand(part string) string {
	c := strings.TrimSpace(part)
	for { // the words before the command are cut off and never copied, so a line of many of them is read once
		was := len(c)
		c = strings.TrimSpace(strings.TrimLeft(c, "@("))
		if at := batchIf.FindStringIndex(c); at != nil {
			c = c[at[1]:]
		}
		if at := batchFor.FindStringIndex(c); at != nil {
			c = c[at[1]:]
		}
		if len(c) >= 4 && strings.EqualFold(c[:4], "else") && (len(c) == 4 || c[4] == ' ' || c[4] == '\t' || c[4] == '(') {
			c = c[4:]
		}
		if len(c) == was {
			break
		}
	}
	c = strings.TrimSpace(strings.TrimRight(c, ") \t"))
	if c == "" || batchRemark.MatchString(c) {
		return ""
	}
	c = batchSelf.ReplaceAllString(c, `.\`)
	c = batchVar.ReplaceAllStringFunc(c, func(v string) string { return "${env:" + strings.Trim(v, "%!") + "}" })
	if m := batchSet.FindStringSubmatch(c); m != nil {
		return "$env:" + m[1] + ` = "` + m[2] + `"`
	}
	words := strings.Fields(c)
	switch first := strings.ToLower(words[0]); {
	case first == "call" && len(words) > 1:
		if strings.HasPrefix(words[1], ":") {
			return "" // a label of the file itself
		}
		return "& " + strings.Join(words[1:], " ")
	case first == wordStartCmd:
		rest := words[1:]
		if len(rest) > 0 && strings.HasPrefix(rest[0], `"`) {
			for len(rest) > 0 && !strings.HasSuffix(rest[0], `"`) {
				rest = rest[1:] // the words of a title
			}
			if len(rest) > 0 {
				rest = rest[1:]
			}
		}
		for len(rest) > 0 && strings.HasPrefix(rest[0], "/") {
			rest = rest[1:]
		}
		if len(rest) == 0 {
			return ""
		}
		return "& " + strings.Join(rest, " ")
	case first == "bitsadmin" || first == "bitsadmin.exe":
		var plain []string
		for _, w := range words[1:] {
			if !strings.HasPrefix(w, "/") {
				plain = append(plain, w)
			}
		}
		if len(plain) >= 2 && strings.Contains(c, "://") {
			return "Start-BitsTransfer -Source " + plain[len(plain)-2] + " -Destination " + plain[len(plain)-1]
		}
		return ""
	case batchFile.MatchString(words[0]) && !strings.Contains(words[0], "://"):
		return "& " + c // a file that is named as the command is run
	}
	return c
}
