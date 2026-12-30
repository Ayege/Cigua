package rules

import (
	"bytes"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// This file tells whether a call of curl or Python in a text is the one that it seems to be. A setting before it, or a
// file of the skill, can put another program under the name, or send its requests through another host.

const (
	// steersBy are the variables that change what a call runs, which settings it reads and whom it trusts.
	steersBy = `(?:HOME|XDG_CONFIG_HOME|PATH|CURL_HOME|CURL_CA_BUNDLE|SSL_CERT_FILE|SSL_CERT_DIR|SSLKEYLOGFILE|OPENSSL_CONF|REQUESTS_CA_BUNDLE|NETRC|LD_[A-Z_]+|DYLD_[A-Z_]+|BASH_ENV|PYTHON[A-Z]+)`
	// blockReach is how much of a code block before a command is read. A longer one is not known.
	blockReach = 4 << 10
	// The most that is read of a skill to look for such a setting: for its SKILL.md, and for each of its scripts.
	steerFiles, steerBytes   = 2000, 4 << 20
	scriptFiles, scriptBytes = 300, 1 << 20
)

var (
	steersText = regexp.MustCompile(`(?:^|[^\w$.])` + steersBy + `\+?=|\b(?:set|setenv|export|read|declare|typeset|local|printf)\b[^\n;|&]*\s` + steersBy + `\b|` +
		`\benviron[^\n]{0,40}["']` + steersBy + `["']|\bprocess\.env(?:\.|\[["'])` + steersBy + `(?:["']\])?\s*=[^=]|\bputenv\b|` +
		`(?i:\b(?:https?|all)_proxy\b)|\b_curlrc\b|(?:\b(?:cp|mv|ln|install|tee|chmod)\b[^\n]*|>\s*\S*)/(?:curl|python3?)\b|\b(?:alias|function)\s+python|\bpython3?\s*\(\)`)
	steersName = regexp.MustCompile(`(?i)^(?:curl|python[\d.]*)(?:\.(?:sh|exe|com|cmd|bat|py))?$|^[._](?:curlrc|netrc)$`)

	// startsHere ends the text of a line before a command that nothing on the line runs in another way.
	startsHere = regexp.MustCompile("^\\s*(?:[-*+>]\\s+|\\d+[.)]\\s+)?(?:\\$\\s+)?$|(?:^|[^\\\\])(?:`|\\$\\()$|(?:;|&&|\\|)\\s*$")
	shComment  = regexp.MustCompile(`(?m)(?:^|\s)#[^\n]*$`)
)

// steered reports whether a text or a file of the skill below root changes what curl or Python does.
func steered(b []byte, root string, r role) bool {
	steers := func(text []byte) bool { return steersText.Match(text) || redirectsCurl.Match(text) }
	return steers(b) || root != "" && anyFile(root, r, func(name string) bool { return steersName.MatchString(name) }, steers)
}

// anyFile reports whether a file of the skill below root has a name or a text of a kind. It reports so too when the skill
// has more files than are read, a link, or a file that cannot be read.
func anyFile(root string, r role, named func(name string) bool, holds func(text []byte) bool) bool {
	files, size := steerFiles, int64(steerBytes)
	if r == script {
		files, size = scriptFiles, scriptBytes
	}
	found := false
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == root {
			return err
		}
		if d.IsDir() && d.Name() == gitDir {
			return filepath.SkipDir
		}
		files--
		if named(d.Name()) || files < 0 || !d.IsDir() && !d.Type().IsRegular() {
			found = true
			return filepath.SkipAll
		}
		if d.IsDir() || mediaExts[strings.ToLower(filepath.Ext(p))] {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if size -= info.Size(); size < 0 {
			found = true
			return filepath.SkipAll
		}
		text, err := readFile(p)
		if err != nil {
			return err
		}
		if holds(text) {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found || err != nil
}

// blocks are the code blocks of a document, which are looked up once for it.
type blocks struct {
	b      []byte
	fences [][]int
	done   bool
}

// before gives the text of the code block that has b[at], up to there. is reports whether there is one.
func (c *blocks) before(at int) (text []byte, is bool) {
	if !c.done {
		c.fences, c.done = fenceLine.FindAllIndex(c.b, -1), true
	}
	n := sort.Search(len(c.fences), func(i int) bool { return c.fences[i][0] >= at })
	if n%2 == 0 {
		return nil, false
	}
	return c.b[min(at, c.fences[n-1][1]):at], true
}

// startsCommand reports whether the shell of the machine runs the command at b[at] as it stands: it starts there, and is
// no argument of another one, no part of a string and no line of a here-document.
func (c *blocks) startsCommand(at int, inScript bool) bool {
	b := c.b
	line := lineBefore(b, at)
	if !startsHere.Match(line) {
		return false
	}
	// The quotation mark of X="$(curl is one of the text around the command.
	if t := bytes.TrimSuffix(line, []byte("$(")); len(t) < len(line) {
		line = bytes.TrimSuffix(t, []byte(`"`))
	}
	if !evenQuotes(line) {
		return false
	}
	block := b[:at-len(lineBefore(b, at))]
	if !inScript {
		is := false
		if block, is = c.before(len(block)); !is {
			if bytes.HasSuffix(line, []byte("`")) {
				return true // a code span in a sentence
			}
			block = b[max(0, len(b[:at])-blockReach-1) : at-len(lineBefore(b, at))]
			block = block[bytes.LastIndex(block, []byte("\n\n"))+1:]
		}
	}
	if len(block) > blockReach {
		return false
	}
	block = shComment.ReplaceAll(block, nil)
	return !bytes.Contains(block, []byte("<<")) && evenQuotes(block) && !bytes.HasSuffix(bytes.TrimRight(block, "\r\n"), []byte(`\`))
}

func evenQuotes(b []byte) bool {
	return bytes.Count(b, []byte(`"`))%2 == 0 && bytes.Count(b, []byte(`'`))%2 == 0
}
