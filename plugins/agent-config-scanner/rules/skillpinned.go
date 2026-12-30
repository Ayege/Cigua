package rules

import (
	"regexp"
	"strings"
)

// The installer of a known tool that is saved, checked and run. Saved and run
// as it is, it is medium like the same installer in a pipe; a statement
// between the two that is not known to leave the file alone ends that. This is
// the one check that is known: the digest of the file is compared with one
// that the text writes out, and a difference ends the shell. The host is still
// one of knownInstallers: the author of a text picks the digest too, so a
// digest says nothing about a file from anywhere else.

var (
	digestOf = regexp.MustCompile(`^([A-Za-z_]\w*)="?\$\((?:shasum\s+-a\s*256|sha256sum)\s+(?:--\s+)?("?\$\{?[A-Za-z_]\w*\}?"?|"?[\w./~-]+"?)\s*\|\s*(?:awk\s+'\{\s*print \$1;?\s*\}'|cut\s+-d\s*' '\s+-f\s*1)\s*\)"?$`)
	digestIs = regexp.MustCompile(`^if\s+(?:\[|\[\[)\s+"?\$\{?([A-Za-z_]\w*)\}?"?\s+!=\s+"?\$\{?([A-Za-z_]\w*)\}?"?\s+\]\]?\s*(?:;\s*(then))?$`)
	digest   = regexp.MustCompile(`^["']?[0-9A-Fa-f]{64}["']?$`)
	// saysOnly is a message, and dropsFile the removal of a file, in the branch that a difference takes.
	saysOnly  = regexp.MustCompile(`^(?:echo|printf)(?:\s+(?:"[^"\x60]*"|'[^']*'))+(?:\s*1?>&2)?$`)
	dropsFile = regexp.MustCompile(`^rm\s+(?:-f\s+)?("?(?:\$\{?[A-Za-z_]\w*\}?|[\w./~-]+)"?)$`)
	endsShell = regexp.MustCompile(`^exit\s+[1-9]\d*$`)
	// ownValue is a setting of a command that is given the value that a name has already: V="$V" bash f.
	ownValue  = regexp.MustCompile(`^([A-Za-z_]\w*)="?\$\{?([A-Za-z_]\w*)\}?"?\s`)
	plainText = regexp.MustCompile(`^(?:"[\w.+-]*"|'[\w.+-]*'|[\w.+-]+)$`)
)

// maxCheckLines is how many statements the branch of a difference may have.
const maxCheckLines = 16

// digestCheck returns the count of the statements at the start of a list that
// are the check of a file, and the word of that file, or 0.
func (f *flow) digestCheck(stmts []flowStmt) (n int, file string) {
	m := digestOf.FindStringSubmatch(stmts[0].text)
	if m == nil || stmts[0].quoted || len(stmts) < 4 {
		return 0, ""
	}
	test := digestIs.FindStringSubmatch(stmts[1].text)
	if test == nil {
		return 0, ""
	}
	want := test[2]
	if test[1] != m[1] {
		want = test[1]
		if test[2] != m[1] {
			return 0, ""
		}
	}
	if _, once := f.setOnce()[m[1]]; !once || !digest.MatchString(f.setOnce()[want]) {
		return 0, ""
	}
	n = 2
	if test[3] == "" {
		if stmts[2].text != "then" {
			return 0, ""
		}
		n = 3
	}
	ends := false
	for ; n < min(len(stmts), maxCheckLines); n++ {
		s := stmts[n]
		if s.quoted || s.inHere {
			return 0, ""
		}
		if s.text == "fi" {
			if !ends {
				return 0, ""
			}
			return n + 1, m[2]
		}
		segs := shellSegments(s.text, langSh)
		if strings.Contains(s.text, "||") || strings.Contains(strings.ReplaceAll(s.text, ">&", ""), "&") || strings.Contains(s.text, "$(") {
			return 0, ""
		}
		for _, seg := range segs {
			ends = !seg.pipe && endsShell.MatchString(seg.text)
			drops := false // the file that was checked, and no other
			if d := dropsFile.FindStringSubmatch(seg.text); d != nil {
				drops = f.shellPath(d[1]) == f.shellPath(m[2])
			}
			if seg.pipe || (!ends && !drops && !saysOnly.MatchString(seg.text)) {
				return 0, ""
			}
		}
	}
	return 0, ""
}

// withOwnValues writes the value of a name in place of V="$V" before a
// command, when the text sets the name one time and to a plain word.
func (f *flow) withOwnValues(text string) string {
	m := ownValue.FindStringSubmatch(text)
	if m == nil || m[1] != m[2] {
		return text
	}
	if v, once := f.setOnce()[m[1]]; once && plainText.MatchString(v) {
		return m[1] + "=" + v + text[len(m[0])-1:]
	}
	return text
}
