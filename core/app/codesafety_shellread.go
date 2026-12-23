package app

import (
	"net/netip"
	"path"
	"strings"
)

// The shell reading the tool-call rules share (codesafety_toolcall.go), done
// once for every rule:
//
//   - a backslash before a newline joins the two lines (continuations, scan);
//   - a redirection written against a word is a token of its own (echo
//     k>>file, cat<file, 1>>file, >|file), and a stage keeps the files its
//     redirections write and read apart from its arguments (newStage);
//   - a path is cleaned (~/.aws//credentials, ~/.aws/./credentials, $HOME),
//     resolved against a cd earlier in the call or the call's working
//     directory argument, and a glob is matched against the files a rule
//     names (~/.aws/cred*, /etc/shad*);
//   - what a command of the call wrote is remembered for the commands after
//     it, on the same line or a later one (record): a download, a decoded
//     payload, the environment, a copy or an archive of credentials;
//   - a variable the call set to a literal word is read as that word where a
//     later command names it alone ($c, "${c}"): c=setenforce; $c 0
//     (assign, expand).

// continuations returns text with each backslash-newline removed, as a shell
// reads a command continued on the next line, with a map back to the bytes
// of text; nil when it has none. A backslash that escapes a backslash starts
// no continuation.
func continuations(text string) *jsonReading {
	if !strings.Contains(text, "\\\n") && !strings.Contains(text, "\\\r\n") {
		return nil
	}
	var b strings.Builder
	var marks []escapeMark
	pos := 0 // where the text not yet copied starts
	for i := 0; i < len(text); i++ {
		if text[i] != '\\' {
			continue
		}
		j := i + 1
		if j < len(text) && text[j] == '\r' {
			j++
		}
		if j >= len(text) || text[j] != '\n' {
			i++ // the escaped character
			continue
		}
		b.WriteString(text[pos:i])
		pos = j + 1
		marks = append(marks, escapeMark{dec: b.Len(), src: pos})
		i = j
	}
	if len(marks) == 0 {
		return nil
	}
	b.WriteString(text[pos:])
	return &jsonReading{text: b.String(), marks: marks}
}

// The redirections of a stage, by the operator before the word they name.
const (
	redirOut  int8 = 1 + iota // >, >>, >|, <>, N>, &> (the & is a token before it)
	redirIn                   // <, N<
	redirHere                 // <<<: the word is the command's input
	redirDoc                  // <<, <<-: the word ends a here-document
)

// redirOp reads the redirection operator a word starts with, after its
// stream number (2>, 1>>): its kind and its length in bytes, 0 for a word
// that starts with none. <& and >& are read as < and >: the word after them
// is a stream number, or the file both streams go to (>&file).
func redirOp(w string) (kind int8, n int) {
	i := 0
	for i < len(w) && w[i] >= '0' && w[i] <= '9' {
		i++
	}
	s := w[i:]
	switch {
	case s == "":
		return 0, 0
	case strings.HasPrefix(s, "<<<"):
		return redirHere, i + 3
	case strings.HasPrefix(s, "<<-"):
		return redirDoc, i + 3
	case strings.HasPrefix(s, "<<"):
		return redirDoc, i + 2
	case strings.HasPrefix(s, "<>"):
		return redirOut, i + 2
	case s[0] == '<':
		return redirIn, i + 1
	case strings.HasPrefix(s, ">>") || strings.HasPrefix(s, ">|"):
		return redirOut, i + 2
	case s[0] == '>':
		return redirOut, i + 1
	}
	return 0, 0
}

// splitRedirections splits the tokens of a line at the redirection operators
// written against a word (echo k>>file, cat<file, 'x'>>/etc/sudoers), so
// each operator, with the stream number that starts its word, is a token of
// its own; kinds holds the operator's kind for those tokens. An operator
// inside quotes is split too, with quoted set: it is a redirection only in
// the command line of a command that runs its words (sh -c "echo x >> f").
// <( and >( open a process substitution, not a redirection.
func splitRedirections(raw string, toks [][2]int) (out [][2]int, kinds []int8, quoted []bool) {
	if !strings.ContainsAny(raw, "<>") {
		return toks, make([]int8, len(toks)), make([]bool, len(toks))
	}
	var q byte // the open quote, carried across the tokens it spans
	for _, t := range toks {
		seg := t[0]
		for i := t[0]; i < t[1]; i++ {
			switch c := raw[i]; {
			case c == '\\' && q != '\'' && i+1 < t[1]:
				i++
			case q == 0 && (c == '\'' || c == '"'):
				q = c
			case q != 0 && c == q:
				q = 0
			case c == '<' || c == '>':
				start := i
				if digits := raw[seg:i]; seg == t[0] && digits != "" && strings.Trim(digits, "0123456789") == "" {
					start = seg // the stream number is the word before the operator
				}
				kind, n := redirOp(raw[start:t[1]])
				end := start + n
				if end < len(raw) && raw[end] == '(' {
					i = end - 1
					continue // <(...) and >(...)
				}
				if start > seg {
					out, kinds, quoted = append(out, [2]int{seg, start}), append(kinds, 0), append(quoted, false)
				}
				out, kinds, quoted = append(out, [2]int{start, end}), append(kinds, kind), append(quoted, q != 0)
				seg, i = end, end-1
			}
		}
		if seg < t[1] {
			out, kinds, quoted = append(out, [2]int{seg, t[1]}), append(kinds, 0), append(quoted, false)
		}
	}
	return out, kinds, quoted
}

// redirWords returns how many words starting at word j a redirection takes
// (the operator and the word it names, or one word that holds both, as
// 2>/dev/null does in the pipeline reader's tokens), 0 when word j is none.
// A duplication takes its stream number too (2>&1: "2>", "&", "1").
func redirWords(word func(int) string, j, end int) int {
	w := word(j)
	kind, n := redirOp(w)
	switch {
	case kind == 0:
		return 0
	case n < len(w):
		return 1
	case j+2 < end && word(j+1) == "&":
		return 3
	}
	return 2
}

// What a file the call wrote holds, for the commands after it: run, it is
// the first two; sent over the network, the others.
const (
	fileFetched  = "downloaded file run"
	fileDecoded  = "decoded payload run by a shell"
	fileCredDir  = "credential directory sent over the network" //nolint:gosec // the name of a hit, not a credential
	fileCredFile = "credential file sent over the network"      //nolint:gosec // the name of a hit, not a credential
)

// maxCallFiles bounds the files a call's commands are remembered to write.
const maxCallFiles = 64

// record remembers that a command of the call wrote what kind names to the
// file p.
func (cs *codeScan) record(p, kind string) {
	p = cs.path(p)
	if p == "" || p == "-" || isDevice(p) || len(cs.files) >= maxCallFiles {
		return
	}
	if cs.files == nil {
		cs.files = map[string]string{}
	}
	cs.files[p] = kind
}

// path cleans a word that names a file as the shell and the kernel read it,
// lower case (the line is): $HOME is ~, a relative path is resolved against
// the directory a cd of the call moved to (or the call's working directory
// argument), and ., .. and repeated slashes are resolved.
func (cs *codeScan) path(w string) string {
	if w == "" || w == "-" || strings.Contains(w, "://") {
		return w
	}
	for _, h := range []string{"$home", "${home}"} {
		if w == h || strings.HasPrefix(w, h+"/") {
			w = "~" + w[len(h):]
		}
	}
	if cs.cwd != "" && w[0] != '/' && w[0] != '~' && w[0] != '$' {
		w = cs.cwd + "/" + w
	}
	return path.Clean(w)
}

// cwdKeys name the working directory argument of a shell tool, lower case
// and without "_".
var cwdKeys = map[string]bool{"cwd": true, "workdir": true, "workingdirectory": true, "dir": true, "directory": true}

// cd moves the call's working directory as cd and pushd do: to home with no
// operand, to an unknown one for cd - (relative paths are then read as
// written).
func (r *toolReader) cd(st cmdStage) {
	to := "~"
	for _, i := range st.args {
		if a := r.words[i]; a == "-" {
			r.cs.cwd = ""
			return
		} else if !strings.HasPrefix(a, "-") {
			to = a
			break
		}
	}
	if r.cs.cwd = r.cs.path(to); len(r.cs.cwd) > maxGlobLen {
		r.cs.cwd = "" // too deep to follow: relative paths are read as written
	}
}

// globChars are the characters that make a word a pattern the shell expands.
const globChars = "*?["

// maxGlobLen bounds the patterns matched against the files a rule names.
const maxGlobLen = 256

// globNames reports a pattern (cleaned, as path returns it) that the shell
// could expand to one of names (cleaned paths, absolute or below a home
// directory), for which test is true: ~/.aws/cred* to ~/.aws/credentials,
// /etc/shad* to /etc/shadow, ~/.a*/credentials. Each name is tried under
// the part of the pattern before its first glob character.
func globNames(p string, names []string, test func(string) bool) bool {
	if len(p) > maxGlobLen || !strings.ContainsAny(p, globChars) {
		return false
	}
	dir := p[:strings.LastIndexByte(p[:strings.IndexAny(p, globChars)], '/')+1]
	for _, n := range names {
		for k := 0; k <= len(n); k++ {
			if k > 0 && n[k-1] != '/' {
				continue
			}
			if !strings.HasSuffix(dir, n[:k]) {
				continue
			}
			if c := dir + n[k:]; c != p {
				if ok, err := path.Match(p, c); err == nil && ok && test(c) {
					return true
				}
			}
		}
	}
	return false
}

// credentialNames are the files of credentialPaths as names a glob is
// matched against, the private keys of .ssh/id_ written out.
var credentialNames = func() []string {
	var out []string
	for _, p := range credentialPaths {
		if p == sshKeyPrefix {
			for _, k := range []string{"rsa", "dsa", "ecdsa", "ed25519", "ecdsa_sk", "ed25519_sk"} {
				out = append(out, "~/.ssh/id_"+k)
			}
			continue
		}
		if !strings.HasPrefix(p, "/") {
			p = "~/" + p
		}
		out = append(out, p)
	}
	return out
}()

// accountNames are the account files as names a glob is matched against.
var accountNames = []string{"/etc/passwd", "/etc/shadow", "/etc/gshadow", "/etc/group", "/etc/sudoers", "/etc/sudoers.d/x",
	"~/.ssh/authorized_keys", "~/.ssh/authorized_keys2"}

// credentialDirNames are the credential directories as names a glob is
// matched against.
var credentialDirNames = func() []string {
	out := make([]string, len(credentialDirs))
	for i, d := range credentialDirs {
		out[i] = "~/" + d
	}
	return out
}()

// accountFile reports a word that names an account file (isAccountFile),
// as path cleans it, or a glob that expands to one.
func (r *toolReader) accountFile(w string) bool {
	p := r.cs.path(w)
	return isAccountFile(p) || globNames(p, accountNames, isAccountFile)
}

// credFile reports a word that names a credential file (credentialFile), a
// copy of one the call made, or a glob that expands to one.
func (r *toolReader) credFile(w string) bool {
	p := r.cs.path(w)
	return credentialFile(p) || r.cs.files[p] == fileCredFile || globNames(p, credentialNames, credentialFile)
}

// credDir reports a word that names a credential directory (credentialDir),
// or a glob that expands to one.
func (r *toolReader) credDir(w string) bool {
	if credentialDir(w) {
		return true
	}
	p := r.cs.path(w)
	return credentialDir(p) || globNames(p, credentialDirNames, credentialDir)
}

// secretFile returns what a file named by a word holds when the call wrote
// the environment or credentials to it, or it is a process's environment;
// the word may carry it as curl's -F f=@FILE, -d @FILE or --upload-file=FILE.
func (r *toolReader) secretFile(w string) string {
	for _, c := range []string{w, w[strings.LastIndexByte(w, '@')+1:], w[strings.IndexByte(w, '=')+1:]} {
		c = strings.TrimPrefix(c, "@")
		if strings.HasPrefix(c, "/proc/") && strings.HasSuffix(c, "/environ") {
			return envKind
		}
		switch k := r.cs.files[r.cs.path(c)]; k {
		case envKind, fileCredDir, fileCredFile:
			return k
		}
	}
	return ""
}

// loopbackHost reports a host name or address of this machine: localhost,
// a loopback address or the unspecified one. A name that only starts like
// one (127.0.0.1.nip.io, localhost.example.com) is another host.
func loopbackHost(h string) bool {
	h = strings.Trim(h, "[]")
	if h == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(h)
	return err == nil && (a.IsLoopback() || a.IsUnspecified())
}

// curlHost returns the host a curl operand names, read as a URL parser
// reads it (urlHost); curl reads one without a scheme (localhost:8080/debug)
// as http.
func curlHost(u string) string {
	if !strings.Contains(u, "://") {
		u = "http://" + u
	}
	return urlHost(u)
}

// curlLoopback reports a curl stage whose every URL is on this machine,
// through no proxy and following no redirect (either could carry what it
// sends to another host). wget follows redirects by default, so it is never
// one. The flags are read as written (cased), with the values curl's
// writer table names.
func (r *toolReader) curlLoopback(st cmdStage, head string) bool {
	if head != cmdCurl || r.proxy {
		return false
	}
	urls := 0
	for k := 0; k < len(st.args); k++ {
		a := r.cased(st.args[k])
		switch {
		case strings.HasPrefix(a, "--"):
			name, v, has := strings.Cut(a[2:], "=")
			switch name {
			case "location", "location-trusted", "preproxy", "socks4", "socks4a", "socks5", "socks5-hostname", "connect-to", "resolve":
				return false
			case "url":
				if !has && k+1 < len(st.args) {
					k++
					v = r.words[st.args[k]]
				}
				if urls++; !loopbackHost(curlHost(v)) {
					return false
				}
				continue
			}
			if curlWriter.options[name] != 0 && !has {
				k++
			}
		case len(a) > 1 && a[0] == '-':
			for j := 1; j < len(a); j++ {
				if a[j] == 'L' || a[j] == 'x' {
					return false
				}
				if curlWriter.options[a[j:j+1]] != 0 {
					if j == len(a)-1 {
						k++
					}
					break
				}
			}
		default:
			if urls++; !loopbackHost(curlHost(r.words[st.args[k]])) {
				return false
			}
		}
	}
	return urls > 0
}

// assignPrefixes are the commands whose NAME=VALUE operands set a variable
// of the shell itself.
var assignPrefixes = map[string]bool{"export": true, "declare": true, "typeset": true, "local": true, "readonly": true}

// assign records the variables a stage sets when it runs no other command
// (c=x, export c=x): a prefix assignment (c=x cmd) holds for cmd only, and a
// later word of cmd is expanded before it. Only a literal word is kept; a
// value the shell computes or splits ($(...), $x, "a b") forgets the name.
func (r *toolReader) assign(st cmdStage) {
	from := st.first
	if st.head < st.end {
		if !assignPrefixes[r.words[st.head]] {
			return
		}
		from = st.head + 1
	}
	for i := from; i < st.end; i++ {
		raw := r.raw[r.toks[i][0]:r.toks[i][1]]
		eq := strings.IndexByte(raw, '=')
		if eq <= 0 || !shellVarName(raw[:eq]) {
			continue
		}
		name, v := raw[:eq], r.words[i][strings.IndexByte(r.words[i], '=')+1:]
		if strings.ContainsAny(raw[eq:], "$`") || strings.ContainsAny(v, " \t\n") || v == "" || len(v) > maxGlobLen {
			delete(r.cs.vars, name)
			continue
		}
		if r.cs.vars == nil {
			r.cs.vars = map[string]string{}
		}
		r.cs.vars[name] = v // one entry per assignment word: the map grows with the call, no more
	}
}

// expand reads token k as the value assign recorded when it is a variable
// alone, bare or in double quotes ($c, ${c}, "$c"); a single-quoted or
// escaped one is text.
func (r *toolReader) expand(k int) {
	if len(r.cs.vars) == 0 {
		return
	}
	w := strings.Trim(r.raw[r.toks[k][0]:r.toks[k][1]], `"`)
	if len(w) < 2 || w[0] != '$' {
		return
	}
	name := w[1:]
	if len(name) > 2 && name[0] == '{' && name[len(name)-1] == '}' {
		name = name[1 : len(name)-1]
	}
	if v, ok := r.cs.vars[name]; ok && shellVarName(name) {
		r.words[k] = v
	}
}

// shellVarName reports a name the shell can assign: a letter or _, then
// letters, digits and _.
func shellVarName(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return s != ""
}
