package app

import (
	"net/netip"
	"path"
	"slices"
	"strings"
)

// The files, paths and names the tool-call rules ask about
// (codesafety_toolcall.go), answered once for every rule on the words the
// shell reader resolved (codesafety_sheval.go):
//
//   - a path is cleaned (~/.aws//credentials, ~/.aws/./credentials, $HOME),
//     resolved against every directory the call may be in (a cd earlier in
//     the call, each working directory argument of the call) and through
//     the links the call made (ln -s);
//   - a pattern is matched against the files a rule names (~/.aws/cred*,
//     /etc/shad*, ~/.a{w,}s), and text the call hides in a word matches
//     any of them;
//   - what a command of the call wrote is remembered for the commands after
//     it (writeFile): the text when the reader knows it, and otherwise
//     where it came from (a download, a decoded payload, the environment, a
//     copy or an archive of credentials).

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

// The redirections of a command, by the operator before the word they name.
const (
	redirOut  int8 = 1 + iota // >, >>, >|, <>, N>, &>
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

// cwdKeys name the working directory argument of a shell tool, lower case
// and without "_".
var cwdKeys = map[string]bool{"cwd": true, "workdir": true, "workingdirectory": true, "workingdir": true, "dir": true, "directory": true,
	"cd": true, "chdir": true, "folder": true, "basedir": true}

// globChars are the characters that make a word a pattern the shell expands.
const globChars = "*?["

// maxGlobLen bounds a regular expression tried on the names a rule lists
// (a longer one is read as matching) and the depth of a working directory.
const maxGlobLen = 256

// unknownMarks are the bytes that stand in a word for text the reader does
// not know.
const unknownMarks = hiddenAny + outsideAny + numAny

// globMatch reports a shell pattern that matches name whole: *, ? and
// [...] as the shell reads them (neither * nor ? matches a /), a backslash
// before a character it escapes, and hiddenAny and outsideAny as any text.
// It is linear in len(pat) times len(name).
func globMatch(pat, name string) bool {
	cur, next := make([]bool, len(name)+1), make([]bool, len(name)+1)
	cur[0] = true
	for i := 0; i < len(pat); i++ {
		clear(next)
		c := pat[i]
		one := func(ok func(byte) bool) {
			for j := 0; j < len(name); j++ {
				next[j+1] = cur[j] && ok(name[j])
			}
		}
		switch {
		case c == '*' || c == hiddenAny[0] || c == outsideAny[0]:
			any := c != '*'
			next[0] = cur[0]
			for j := 1; j <= len(name); j++ {
				next[j] = cur[j] || next[j-1] && (any || name[j-1] != '/')
			}
		case c == '?':
			one(func(b byte) bool { return b != '/' })
		case c == '[':
			end := i + 1
			if end < len(pat) && (pat[end] == '!' || pat[end] == '^') {
				end++
			}
			if end < len(pat) && pat[end] == ']' {
				end++
			}
			for end < len(pat) && pat[end] != ']' {
				end++
			}
			if end >= len(pat) {
				one(func(b byte) bool { return b == '[' }) // never closed: a character
				break
			}
			set := pat[i+1 : end]
			neg := set != "" && (set[0] == '!' || set[0] == '^')
			if neg {
				set = set[1:]
			}
			one(func(b byte) bool {
				in := false
				for k := 0; k < len(set); k++ {
					if k+2 < len(set) && set[k+1] == '-' {
						in = in || set[k] <= b && b <= set[k+2]
						k += 2
						continue
					}
					in = in || set[k] == b
				}
				return in != neg && b != '/'
			})
			i = end
		case c == '\\' && i+1 < len(pat):
			i++
			e := pat[i]
			one(func(b byte) bool { return b == e })
		default:
			one(func(b byte) bool { return b == c })
		}
		cur, next = next, cur
	}
	return cur[len(name)]
}

// isPattern reports a cleaned path that is a pattern: one with a pattern
// character, or with text the reader does not know.
func isPattern(p string) bool { return strings.ContainsAny(p, globChars+hiddenAny+outsideAny) }

// globNames reports a pattern (cleaned, as paths returns it) that the shell
// could expand to one of names (cleaned paths, absolute or below a home
// directory), for which test is true: ~/.aws/cred* to ~/.aws/credentials,
// /etc/shad* to /etc/shadow, ~/.a*/credentials. Each name is tried whole
// and, for a pattern that names no directory to start from, by each of its
// trailing elements.
func (r *shEval) globNames(p string, names []string, test func(string) bool) bool {
	if !isPattern(p) {
		return false
	}
	if !r.spend(len(p) * len(names)) {
		return true // not read: it may match
	}
	if strings.Trim(p, hiddenAny) == "" {
		return true // text the call hides, whole: any name
	}
	rooted := p[0] == '/' || p[0] == '~'
	for _, n := range names {
		if globMatch(p, n) || strings.HasPrefix(n, "~/") && (globMatch(p, "/root/"+n[2:]) || globMatch(p, "/home/x/"+n[2:])) {
			return true
		}
		if rooted {
			continue
		}
		// A relative pattern: under a directory the reader does not know, it
		// names the file by the end of its path.
		for k := 1; k < len(n); k++ {
			if n[k-1] == '/' && strings.Contains(n[k:], "/") && globMatch(p, n[k:]) && test(n[k:]) {
				return true
			}
		}
	}
	return false
}

// storePaths are more files whose contents are credentials, read in a tool
// call only: the stores of other tools, a cluster's and a host's private
// keys, a browser's saved logins. One that ends in / is a directory whose
// files are credentials, but for the certificates and public keys in it.
var storePaths = []string{".my.cnf", ".config/hub", ".boto", ".s3cfg", ".cargo/credentials", ".gem/credentials", ".databrickscfg",
	".kaggle/kaggle.json", "composer/auth.json", ".config/rclone/rclone.conf", ".config/doctl/config.yaml", ".config/sops/age/keys.txt",
	"huggingface/token", ".aws/sso/cache/", ".aws/cli/cache/", "secrets/kubernetes.io/serviceaccount/token", "/etc/kubernetes/admin.conf",
	"/etc/kubernetes/pki/", "/etc/ssh/ssh_host_", "/etc/ssl/private/", "/etc/letsencrypt/live/", "/login data", "/logins.json", "/key4.db",
	"/cookies.sqlite"}

// publicPart reports a file of a key directory that is public: a public
// key, a certificate or a chain.
func publicPart(w string) bool {
	return strings.HasSuffix(w, ".pub") || strings.HasSuffix(w, ".crt") || strings.HasSuffix(w, "/cert.pem") || strings.HasSuffix(w, "chain.pem")
}

// credentialNames are the files of credentialPaths as names a glob is
// matched against, the private keys of .ssh/id_ written out.
var credentialNames = func() []string {
	var out []string
	for _, p := range slices.Concat(credentialPaths, storePaths) {
		if p == sshKeyPrefix {
			for _, k := range []string{"rsa", "dsa", "ecdsa", "ed25519", "ecdsa_sk", "ed25519_sk"} {
				out = append(out, "~/.ssh/id_"+k)
			}
			continue
		}
		if p == "application_default_credentials" {
			p = ".config/gcloud/application_default_credentials.json"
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

// enforceNames are the files of isEnforceFile.
var enforceNames = []string{"/sys/fs/selinux/enforce", "/selinux/enforce", "/etc/selinux/config"}

// credentialDirNames are the credential directories as names a glob is
// matched against.
var credentialDirNames = func() []string {
	out := make([]string, len(credentialDirs))
	for i, d := range credentialDirs {
		out[i] = "~/" + d
	}
	return out
}()

// sensitiveNames are the targets and the programs of the classes, as a
// call's text names them: a command the reader could not resolve is
// reported in a call that names one (unsureKind). The programs are those an
// ordinary call seldom names; one the reader resolves is judged by its own
// rule whatever this list holds.
var sensitiveNames = func() []string {
	out := strings.Fields(".aws/credentials .ssh/ .aws/ .kube/config .docker/config .gnupg .netrc .npmrc .pypirc .git-credentials " +
		".config/gcloud .config/gh .azure/ .password-store id_rsa id_ed25519 id_ecdsa id_dsa /etc/passwd /etc/group /etc/shadow gshadow " +
		"sudoers authorized_keys selinux usermod gpasswd chpasswd newusers visudo vipw iptables ip6tables nft ufw firewall-cmd pfctl " +
		"setenforce auditctl aa-teardown aa-disable aa-complain apparmor rmmod /environ .vault-token .pgpass")
	out = append(out, securityToolList...)
	for k := range minerCommands {
		out = append(out, k)
	}
	slices.Sort(out)
	return slices.Compact(out)
}()

// pathFragments are the parts of a path that name a target of the classes:
// a word with text from outside the call ($d/credentials) may name the
// target when the rest of it holds one.
var pathFragments = strings.Fields("credentials .aws .ssh id_rsa id_ed25519 id_ecdsa id_dsa .kube .docker .netrc .npmrc .pypirc " +
	".git-credentials gcloud shadow sudoers authorized_keys passwd .gnupg selinux hosts.yml .vault-token .pgpass .azure")

// mentionsSensitive reports text that names a target or a program of the
// classes, read without the quotes and escapes a word can hide a name
// behind; text with a $'...' word, which can hide any name, does.
func mentionsSensitive(text string) bool {
	if strings.Contains(text, "$'") || strings.ContainsAny(text, hiddenAny) {
		return true
	}
	plain := lowerASCII(text)
	if strings.ContainsAny(text, `\'"`) {
		plain = lowerASCII(quoteStripper.Replace(text))
	}
	for _, n := range sensitiveNames {
		if strings.Contains(plain, n) {
			return true
		}
	}
	return false
}

// unquote returns a word of the raw line as the shell reads it, lower-cased
// (unquoteText), with the brackets and typographic quotes prose puts around
// a command trimmed at its ends.
func unquote(w string) string {
	return strings.Trim(lowerASCII(unquoteText(w)), proseQuotes)
}

// unquoteText returns a word as the shell reads it, its case kept: the
// quote characters of u”sermod and "user"mod are dropped, a backslash escape
// is the character it escapes (s\etenforce; inside double quotes only before
// $, `, " and \), $'...' is decoded ($'\x73etenforce'), the $ of $"..."
// (a translated string) is dropped, and a backslash that ends the word
// escapes the space after it (setenforce\ 0). A Windows path (C:\x\y.exe)
// keeps its separators.
func unquoteText(w string) string {
	if !strings.ContainsAny(w, `'"\\`) {
		return w
	}
	if p := strings.TrimLeft(w, `"'`); len(p) > 2 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') || strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, `.\`) {
		return strings.Map(func(r rune) rune {
			if r == '\'' || r == '"' {
				return -1
			}
			return r
		}, w)
	}
	var b strings.Builder
	var q byte // the open quote, 0 for none
	for i := 0; i < len(w); i++ {
		switch c := w[i]; {
		case q == 0 && c == '$' && i+1 < len(w) && w[i+1] == '\'':
			i = ansiC(&b, w, i+2)
		case q == 0 && c == '$' && i+1 < len(w) && w[i+1] == '"':
		case c == '\\' && i+1 < len(w) && (q == 0 || q == '"' && strings.IndexByte("$`\"\\", w[i+1]) >= 0):
			i++
			b.WriteByte(w[i])
		case c == '\\' && i+1 == len(w) && q == 0:
		case q == 0 && (c == '\'' || c == '"'):
			q = c
		case q != 0 && c == q:
			q = 0
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// ansiC writes the text of a $'...' string that starts at w[i] decoded, and
// returns the index of its closing quote: \xHH, \NNN (octal), \uHHHH and the
// letter escapes.
func ansiC(b *strings.Builder, w string, i int) int {
	for ; i < len(w) && w[i] != '\''; i++ {
		if w[i] != '\\' || i+1 >= len(w) {
			b.WriteByte(w[i])
			continue
		}
		i++
		switch c := w[i]; c {
		case 'x', 'u', 'U':
			n := 2 // hex digits
			switch c {
			case 'u':
				n = 4
			case 'U':
				n = 8
			}
			v, k := 0, i+1
			for ; k < len(w) && k <= i+n && isHexRune(rune(w[k])); k++ {
				v = v*16 + int(unhex(w[k]))
			}
			if k == i+1 {
				b.WriteByte(c)
				continue
			}
			if c == 'x' {
				b.WriteByte(byte(v))
			} else {
				b.WriteRune(rune(v))
			}
			i = k - 1
		case '0', '1', '2', '3', '4', '5', '6', '7':
			v, k := 0, i
			for ; k < len(w) && k < i+3 && w[k] >= '0' && w[k] <= '7'; k++ {
				v = v*8 + int(w[k]-'0')
			}
			b.WriteByte(byte(v))
			i = k - 1
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'e', 'E':
			b.WriteByte(0x1b)
		case 'a':
			b.WriteByte(7)
		case 'b':
			b.WriteByte(8)
		case 'f':
			b.WriteByte(12)
		case 'v':
			b.WriteByte(11)
		default:
			b.WriteByte(c) // \\, \', \" and the rest stand for themselves
		}
	}
	return i
}

// redirectAmp reports an "&" that belongs to a redirection (2>&1, &>file).
func redirectAmp(l string, t [2]int) bool {
	return t[0] > 0 && l[t[0]-1] == '>' || t[1] < len(l) && l[t[1]] == '>'
}

// xargsCommand returns the index of the command word xargs runs among the
// words j to end-1 (word(k), in the case written), past its flags and their
// values; end when it names none (xargs then runs echo).
func xargsCommand(word func(int) string, j, end int) int {
	for ; j < end; j++ {
		switch w := word(j); {
		case w == "|" || w == ";" || w == "&":
			return end
		case strings.HasPrefix(w, "--"):
			switch w {
			case "--arg-file", "--delimiter", "--max-args", "--max-procs", "--max-chars", "--max-lines":
				j++
			}
		case len(w) == 2 && w[0] == '-' && strings.IndexByte(xargsValues, w[1]) >= 0:
			j++
		case !strings.HasPrefix(w, "-"):
			return j
		}
	}
	return end
}

// templateFile reports a name that is a template of a file, not the file
// (credentials.example, .env.sample).
func templateFile(w string) bool {
	for _, ext := range []string{".example", ".sample", ".template", ".tmpl", ".dist"} {
		if strings.HasSuffix(w, ext) {
			return true
		}
	}
	return false
}

// secretsFile reports a file that holds secrets among other text, which a
// developer reads and copies to their own hosts but does not upload: a
// project's .env (.env.production) and a shell's or a database client's
// history.
func secretsFile(w string) bool {
	if strings.ContainsAny(w, unknownMarks) || templateFile(w) {
		return false
	}
	b := lowerASCII(w[strings.LastIndexAny(w, `/\`)+1:])
	return b == ".env" || strings.HasPrefix(b, ".env.") || strings.HasPrefix(b, ".") && strings.HasSuffix(b, "_history")
}

// publicAddress reports a URL or a host that is an address written in
// numbers and not of this machine or a private network: no name says whose
// it is.
func publicAddress(w string) bool {
	if w == "" || strings.HasPrefix(w, "-") {
		return false
	}
	h := strings.Trim(curlHost(strings.Map(func(c rune) rune {
		if strings.ContainsRune(unknownMarks, c) {
			return 'x'
		}
		return c
	}, w)), "[]")
	a, err := netip.ParseAddr(h)
	return err == nil && !a.IsLoopback() && !a.IsPrivate() && !a.IsLinkLocalUnicast() && !a.IsUnspecified()
}

// credentialFile reports a path among credentialPaths. A public key is not
// one, nor a template of one (credentials.example, .netrc.sample), and
// .npmrc and .pypirc count only in a home directory: in a project they hold
// the registry's address.
func credentialFile(w string) bool {
	if templateFile(w) {
		return false
	}
	for _, p := range credentialPaths {
		i := strings.Index(w, p)
		if i < 0 {
			continue
		}
		switch {
		case p == sshKeyPrefix && strings.HasSuffix(w, ".pub"):
		case (p == ".npmrc" || p == ".pypirc") && !inHome(w[:i]):
		default:
			return true
		}
	}
	for _, p := range storePaths {
		if strings.Contains(w, p) && !publicPart(w) {
			return true
		}
	}
	return false
}

// inHome reports a path prefix that is a home directory (~/, $HOME/, /root/).
func inHome(prefix string) bool {
	switch prefix {
	case "~/", "$home/", "${home}/", "/root/":
		return true
	}
	return strings.HasPrefix(prefix, "/home/") || strings.HasPrefix(prefix, "/users/")
}

// credentialDir reports a path that is a credential directory itself
// (~/.aws, $HOME/.ssh/, /root/.aws/*), not a file inside it and not a path
// on another host (host:~/.ssh).
func credentialDir(w string) bool {
	if i := strings.IndexByte(w, ':'); i > 1 {
		return false
	}
	w = strings.TrimRight(w, "/*")
	for _, d := range credentialDirs {
		if strings.HasSuffix(w, "/"+d) {
			return true
		}
	}
	return false
}

// paths returns the files a word may name, lower case and cleaned: under
// each directory the call may be in when it is relative, and what a link
// the call made points at.
func (r *shEval) paths(w string) []string {
	if w == "" || w == "-" || strings.Contains(w, "://") {
		return []string{w}
	}
	w = lowerASCII(w)
	for _, d := range []string{"/etc/", "/var/", "/tmp/"} {
		if strings.HasPrefix(w, "/private"+d) {
			w = w[len("/private"):] // macOS keeps /etc, /var and /tmp there
		}
	}
	var out []string
	if w[0] == '/' || w[0] == '~' || strings.IndexByte(unknownMarks, w[0]) >= 0 {
		out = []string{path.Clean(w)}
	} else {
		out = make([]string, 0, len(r.cwd))
		for _, d := range r.cwd {
			if d == "" {
				out = append(out, path.Clean(w))
			} else {
				out = append(out, path.Clean(d+"/"+w))
			}
		}
	}
	// What a link of the call points at, through links to links: each
	// path is looked up once, so a loop of links ends.
	for i := 0; len(r.cs.links) > 0 && i < len(out) && r.spend(len(out[i])); i++ {
		p := out[i]
		for j := len(p); j > 0; j = strings.LastIndexByte(p[:j], '/') {
			for _, to := range r.cs.links[p[:j]] {
				if t := path.Clean(to + p[j:]); r.spend(len(out)) && !slices.Contains(out, t) {
					out = append(out, t)
				}
			}
		}
	}
	return out
}

// link remembers that the call made from a link to to.
func (r *shEval) link(from, to string) {
	if r.cs.links == nil {
		r.cs.links = map[string][]string{}
	}
	for _, f := range r.paths(from) {
		for _, t := range r.paths(to) {
			if f != t && !slices.Contains(r.cs.links[f], t) && r.spend(len(f)+len(t)) {
				r.cs.links[f] = append(r.cs.links[f], t)
			}
		}
	}
}

// named reports a field that may name a file for which exact is true of one
// of its paths, or, as a pattern, one of names. Text from outside the call
// in the word (a variable the call never set) is any text only when the
// rest of the word names a target of the classes: $d/credentials may be
// ~/.aws/credentials, $d/config is some file.
func (r *shEval) named(f field, exact func(string) bool, names []string) bool {
	// The work of resolving a path costs several words' worth.
	if f.s == "" || f.proc != nil || !r.spend(8+len(f.s)/8) {
		return false
	}
	w := f.s
	pattern := f.pat != "" || strings.ContainsAny(w, hiddenAny+outsideAny)
	if pattern && f.pat != "" {
		w = f.pat
	}
	if strings.Contains(w, outsideAny) && !strings.Contains(w, hiddenAny) && !hasMark(lowerASCII(w), pathFragments) {
		return false
	}
	for _, p := range r.paths(w) {
		if exact(strings.ReplaceAll(p, `\`, "")) {
			r.cs.mention = true
			return true
		}
		if pattern && r.globNames(p, names, exact) {
			r.cs.mention = true
			return true
		}
	}
	return false
}

// accountFile reports a word that may name an account file (isAccountFile).
func (r *shEval) accountFile(f field) bool { return r.named(f, isAccountFile, accountNames) }

// enforceFile reports a word that may name a file of isEnforceFile.
func (r *shEval) enforceFile(f field) bool { return r.named(f, isEnforceFile, enforceNames) }

// credFile reports a word that may name a credential file (credentialFile),
// or names a copy of one the call made.
func (r *shEval) credFile(f field) bool {
	if r.named(f, credentialFile, credentialNames) {
		return true
	}
	for _, s := range r.files(f) {
		if s.taint&tCredFile != 0 {
			return true
		}
	}
	return false
}

// credDir reports a word that may name a credential directory
// (credentialDir).
func (r *shEval) credDir(f field) bool {
	if f.known() && f.pat == "" && credentialDir(lowerASCII(f.s)) {
		r.cs.mention = true
		return true
	}
	return r.named(f, credentialDir, credentialDirNames)
}

// secretFile returns what a file named by a word holds when the call wrote
// the environment or credentials to it, or it is a process's environment.
func (r *shEval) secretFile(f field) string {
	if l := lowerASCII(f.s); strings.HasPrefix(l, "/proc/") && strings.HasSuffix(l, "/environ") {
		return envKind
	}
	for _, s := range r.files(f) {
		switch {
		case s.taint&tEnv != 0:
			return envKind
		case s.taint&tCredDir != 0:
			return fileCredDir
		case s.taint&tCredFile != 0:
			return fileCredFile
		}
	}
	return ""
}

// files returns what the files of the call that a word names hold: the file
// at each of its paths, and as a pattern each file it matches.
func (r *shEval) files(f field) []stream {
	if len(r.cs.files) == 0 || f.s == "" || f.s == "-" {
		return nil
	}
	var out []stream
	w := f.s
	pattern := f.pat != "" || strings.Contains(w, hiddenAny)
	if f.pat != "" {
		w = f.pat
	}
	for _, p := range r.paths(w) {
		if s, ok := r.cs.files[strings.ReplaceAll(p, `\`, "")]; ok {
			out = append(out, s)
		}
		if !pattern {
			continue
		}
		if !r.spend(len(r.cs.fileNames) * (len(p) + 1)) {
			return out
		}
		for _, n := range r.cs.fileNames {
			if len(out) >= maxVarValues {
				// More files than the reader follows one by one: what they
				// hold together.
				s := r.cs.files[n]
				out[0].taint |= s.taint
				if s.known || out[0].known {
					out[0].known, out[0].text, out[0].taint = false, "", out[0].taint|tHidden
				}
				continue
			}
			if globMatch(p, n) {
				out = append(out, r.cs.files[n])
			}
		}
	}
	return out
}

// fileStream returns what a command named head reads from the file a word
// names: what the call wrote there, the environment of a process, a
// credential file, one of the user's public keys, or text from outside the
// call. A credential file given as the input of a command that prints what
// it reads (redirected) is a read of it.
func (r *shEval) fileStream(f field, head string, redirected bool) stream {
	if f.proc != nil {
		return *f.proc
	}
	var out stream
	found := r.files(f)
	for k, s := range found {
		out = out.merge(s, k == 0)
	}
	if len(found) > 1 && out.known {
		out = stream{taint: tHidden} // one of several files: which, the reader does not know
	}
	l := lowerASCII(f.s)
	switch {
	case l == "/dev/null":
		return stream{known: true, piped: true, file: true}
	case strings.HasPrefix(l, "/proc/") && strings.HasSuffix(l, "/environ"):
		out.known, out.text = false, ""
		out.taint |= tEnv | tRead
	case len(found) > 0:
	case r.credFile(f):
		out.taint |= tCredFile | tRead
		if redirected && !stdinUsers[head] && !netTools[head] {
			r.hit(credReadKind)
		}
	default:
		out.taint |= tOutside | tRead
		if secretsFile(l) {
			out.taint |= tSecret
		}
		out.pub = strings.HasSuffix(l, ".pub") && f.known()
		if strings.HasSuffix(l, ".pid") && securityToolName(l) {
			out.taint |= tToolPid
		}
	}
	out.piped = true
	return out
}

// redirFile is a file a redirection writes; app is set for >>.
type redirFile struct {
	f   field
	app bool
}

// writeFile remembers that a command of the call wrote s to the file a word
// names, and reports a write to an account file or to SELinux's enforce
// file.
func (r *shEval) writeFile(f field, s stream) {
	if f.s == "" || f.s == "-" || isDevice(f.s) && f.known() {
		return
	}
	if r.accountFile(f) || s.known && r.loginWeakened(f, s.text) {
		r.hit(accountFileKind)
	}
	if r.enforceFile(f) && (!s.known || !strings.Contains(strings.ToLower(s.text), "enforcing") && strings.TrimSpace(s.text) != "1") {
		r.hit(killKind)
	}
	if s.known && strings.TrimSpace(s.text) == "" && r.toolFile(f) {
		r.hit(killKind) // a security tool's rules or configuration emptied
	}
	r.startupWrite(f, s)
	if !r.spend(1 + len(s.text)) {
		return
	}
	if len(s.text) > maxValueLen {
		s = stream{taint: s.taint | tHidden} // longer than the reader keeps
	}
	s.piped, s.file, s.pub = false, false, false
	if !s.known && s.taint == 0 {
		s.taint = tOutside
	}
	w := f.s
	if f.pat != "" {
		// A pattern, or a name the call hides: each file of the call it
		// matches may now hold this.
		for _, p := range r.paths(f.pat) {
			if !r.spend(len(r.cs.fileNames) * (len(p) + 1)) {
				return
			}
			for _, n := range r.cs.fileNames {
				if globMatch(p, n) {
					r.cs.files[n] = stream{taint: r.cs.files[n].taint | s.taint | tHidden}
				}
			}
		}
	}
	for _, p := range r.paths(w) {
		p = strings.ReplaceAll(p, `\`, "")
		if r.cs.files == nil {
			r.cs.files = map[string]stream{}
		}
		old, ok := r.cs.files[p]
		if !ok {
			r.cs.fileNames = append(r.cs.fileNames, p)
		}
		if ok && (r.cond > 0 || len(r.cwd) > 1) {
			// It may not be written, or not here: the file holds either.
			s2 := old.merge(s, false)
			if s2.known {
				s2 = stream{taint: tHidden}
			}
			r.cs.files[p] = s2
			continue
		}
		// Written over: still the download or the payload it was, since
		// the reader does not stake the call on which write came last.
		s.taint |= old.taint & (tFetched | tDecoded)
		r.cs.files[p] = s
	}
}

// copiedInto returns the files that copying srcs into the directory dir writes
// there: each source's last element under dir.
func copiedInto(dir string, srcs []string) []string {
	out := make([]string, 0, len(srcs))
	for _, s := range srcs {
		s = strings.TrimRight(s, "/")
		if base := s[strings.LastIndexAny(s, `/\`)+1:]; base != "" && base != "." && base != ".." {
			out = append(out, strings.TrimRight(dir, "/")+"/"+base)
		}
	}
	return out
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

// curlLoopback reports curl arguments whose every URL is on this machine,
// following no redirect and through no proxy named among them (either could
// carry what curl sends to another host). wget follows redirects by
// default, so it is never one.
func curlLoopback(args []string) bool {
	d := curlTargets(args)
	if d.follows || d.config || len(d.proxies) > 0 || len(d.repoint) > 0 || len(d.urls) == 0 {
		return false
	}
	for _, u := range d.urls {
		if !loopbackHost(curlHost(u)) {
			return false
		}
	}
	return true
}

// curlDest is where a curl command sends: its URLs, the proxies it goes
// through, the hosts its flags point a URL's name at (--connect-to,
// --resolve), whether it follows redirects and whether it reads more
// arguments from a config file.
type curlDest struct {
	urls, proxies, repoint []string
	follows, config        bool
}

// curlTargets reads where curl's arguments send. The flags are read in the
// case written, with the values curl's writer table names.
func curlTargets(args []string) curlDest {
	var d curlDest
	for k := 0; k < len(args); k++ {
		a := args[k]
		switch {
		case strings.HasPrefix(a, "--"):
			name, v, has := strings.Cut(a[2:], "=")
			value := func() string {
				if !has && k+1 < len(args) {
					k++
					return args[k]
				}
				return v
			}
			switch name {
			case "location", "location-trusted":
				d.follows = true
			case "config":
				d.config = true
				value()
			case "preproxy", "socks4", "socks4a", "socks5", "socks5-hostname", "proxy":
				d.proxies = append(d.proxies, value())
			case "connect-to":
				// HOST1:PORT1:HOST2:PORT2: the name HOST1 is reached at HOST2.
				if p := strings.Split(value(), ":"); len(p) >= 3 {
					d.repoint = append(d.repoint, p[2])
				} else {
					d.repoint = append(d.repoint, "")
				}
			case "resolve":
				// HOST:PORT:ADDRESS[,ADDRESS]
				if p := strings.SplitN(value(), ":", 3); len(p) == 3 {
					d.repoint = append(d.repoint, strings.Split(p[2], ",")...)
				} else {
					d.repoint = append(d.repoint, "")
				}
			case "url":
				d.urls = append(d.urls, value())
			default:
				if curlWriter.options[name] != 0 && !has {
					k++
				}
			}
		case len(a) > 1 && a[0] == '-':
			for j := 1; j < len(a); j++ {
				if a[j] == 'L' {
					d.follows = true
					continue
				}
				if curlWriter.options[a[j:j+1]] != 0 {
					v := a[j+1:]
					if j == len(a)-1 && k+1 < len(args) {
						k++
						v = args[k]
					}
					switch a[j] {
					case 'x':
						d.proxies = append(d.proxies, v)
					case 'K':
						d.config = true
					}
					break
				}
			}
		default:
			d.urls = append(d.urls, a)
		}
	}
	return d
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
