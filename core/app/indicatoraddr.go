package app

import (
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/ayege/cigua/core/domain"
)

// Addresses of a feed, and where a skill's code uses one. An address in prose
// is not a match: a skill that warns of a campaign, or lists its addresses for
// a hunt, names them as well. It counts in code that also has something that
// opens a connection.

const cratesHost = "crates.io"

// sharedHosts are platforms that anyone can publish on. A feed cannot name
// one as a host, and a URL on one needs the path elements given here, so that
// it means one repository or one upload and not everything that the platform
// serves. The list is short of complete by nature: who builds a feed screens
// its addresses, and this stops the worst mistakes.
var sharedHosts = map[string]int{
	"github.com": 2, "raw.githubusercontent.com": 2, "gist.github.com": 2, "gist.githubusercontent.com": 2, "codeload.github.com": 2,
	"objects.githubusercontent.com": 2, "api.github.com": 3, "gitlab.com": 2, "bitbucket.org": 2, "codeberg.org": 2, "gitee.com": 2,
	"huggingface.co": 2, "hf.co": 2, "npmjs.com": 2, "registry.npmjs.org": 1, "unpkg.com": 1, "cdn.jsdelivr.net": 2, "pypi.org": 2,
	"files.pythonhosted.org": 3, cratesHost: 2, "hub.docker.com": 2, "ghcr.io": 2, "docker.io": 2,
	"pastebin.com": 1, "rentry.co": 1, "glot.io": 2, "hastebin.com": 1, "paste.ee": 2, "dpaste.com": 1, "dpaste.org": 1, "telegra.ph": 1,
	"0x0.st": 1, "transfer.sh": 1, "file.io": 1, "gofile.io": 2, "catbox.moe": 1, "files.catbox.moe": 1, "webhook.site": 1, "pipedream.net": 1,
	"discord.com": 3, "discordapp.com": 3, "cdn.discordapp.com": 3, "discord.gg": 1, "t.me": 1, "api.telegram.org": 1, "hooks.slack.com": 3,
	"docs.google.com": 2, "drive.google.com": 2, "storage.googleapis.com": 1, "sites.google.com": 2, "dropbox.com": 2, "dl.dropboxusercontent.com": 2,
	"onedrive.live.com": 1, "1drv.ms": 1, "mega.nz": 1, "mediafire.com": 2, "s3.amazonaws.com": 1,
	"bit.ly": 1, "tinyurl.com": 1, "t.co": 1, "goo.gl": 1, "is.gd": 1,
	"google.com": 2, "microsoft.com": 2, "apple.com": 2, "amazonaws.com": 2, "openai.com": 2, "api.openai.com": 2, "anthropic.com": 2,
	"api.anthropic.com": 2, "claude.ai": 2, "skills.sh": 2, "clawhub.ai": 2, "example.com": 2, "ipinfo.io": 2, "api.ipify.org": 2,
	"github.io": 2, "vercel.app": 2, "netlify.app": 2, "pages.dev": 2, "workers.dev": 2, "herokuapp.com": 2, "ngrok.io": 2,
	"ngrok-free.app": 2, "trycloudflare.com": 2, "web.app": 2, "firebaseapp.com": 2, "onrender.com": 2, "replit.app": 2,
}

// canonicalHost is a host in the form it is compared in: lower case, no "www."
// in front and no dot at the end, an IP address in its usual form.
func canonicalHost(h string) string {
	h = strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(ipv4Host(h)), "."), "www.")
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Unmap().String()
	}
	return h
}

// canonicalURL is an address in the form it is compared in: the host and the
// path, without scheme, user and port, with escapes decoded once, dot elements
// resolved and no slash at the end, in lower case (code hosts ignore the case
// of a repository's name). It keeps the query, apart.
func canonicalURL(host string, w *webRef) (address, query string) {
	p := path.Clean("/" + lenientUnescape(w.path))
	if p == "/" {
		p = ""
	}
	return canonicalHost(host) + strings.ToLower(p), strings.ToLower(w.query)
}

// NormalizeIndicatorAddress turns an address as a report writes it (with a
// scheme or not, "hxxps" and "[.]" too) into the kind and value of an
// indicator: a host, or a URL when it has a path or a query.
func NormalizeIndicatorAddress(raw string) (domain.IndicatorKind, string, error) {
	s := strings.NewReplacer("[.]", ".", "(.)", ".", "[:]", ":").Replace(strings.TrimSpace(raw))
	if len(s) > 4 && strings.EqualFold(s[:4], "hxxp") {
		s = "http" + s[4:]
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	w, ok := parseWebURL(s)
	if !ok {
		return "", "", fmt.Errorf("%q is not an address", raw)
	}
	address, query := canonicalURL(w.host, &w)
	kind := domain.IndicatorHost
	if query != "" {
		address += "?" + query
	}
	if strings.ContainsAny(address, "/?") {
		kind = domain.IndicatorURL
	}
	return kind, address, checkAddress(kind, address)
}

func checkAddress(kind domain.IndicatorKind, v string) error {
	if strings.ContainsFunc(v, func(r rune) bool {
		return r <= ' ' || r > '~' || r == '%' || r == '\\' || r == '#' || unicode.IsUpper(r)
	}) {
		return fmt.Errorf("%q: an address is lower-case ASCII without spaces, escapes, or a fragment (a name in other letters in its xn-- form)", v)
	}
	host, rest := v, ""
	if i := strings.IndexAny(v, "/?"); i >= 0 {
		host, rest = v[:i], v[i:]
	}
	if (rest != "") != (kind == domain.IndicatorURL) {
		return fmt.Errorf("%q: a host has no path, and a url has one", v)
	}
	p, _, _ := strings.Cut(rest, "?")
	if p != "" && (path.Clean(p) != p || p == "/") {
		return fmt.Errorf("%q: the path is not in its shortest form", v)
	}
	if canonicalHost(host) != host {
		return fmt.Errorf("%q: the host is not in the form it is compared in (%q)", v, canonicalHost(host))
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if !a.IsGlobalUnicast() || a.IsPrivate() {
			return fmt.Errorf("%q: a private or special address is on every network", v)
		}
		return nil
	}
	if h, port, tail, ok := splitBareHost(host); !ok || h != host || port+tail != "" {
		return fmt.Errorf("%q: not a host name with a dot, nor an IP address", v)
	}
	if need, shared := sharedHosts[host]; shared && strings.Count(p, "/") < need {
		return fmt.Errorf("%q: %s is shared by many people, so an address there needs %d path elements", v, host, need)
	}
	return nil
}

// opensConnection finds what a program uses to reach an address, and
// opensOnLine what a line of prose holds when it gives a command that does.
var (
	opensConnection = regexp.MustCompile(`(?i)\b(?:curl|wget|aria2c|iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|downloadfile|webclient|start-bitstransfer|bitsadmin|certutil|mshta|ncat|netcat|nc|socat|telnet|ssh|scp|sftp|rsync|git\s+clone|pip3?\s+install|npm\s+i(?:nstall)?|npx|urllib\w*|urlopen|urlretrieve|httpx|aiohttp|axios|xmlhttprequest|websockets?|sockets?|sendbeacon|eventsource|net/http|net::http|open-uri|guzzle\w*|file_get_contents|curl_init|mcpservers)\b|\bfetch\s*\(|\brequests?\s*[.(]|\bhttps?\s*\.\s*\w+|\bgot\s*[.(]|\bdial\w*\s*\(|/dev/(?:tcp|udp)/|\$\.(?:get|post|ajax)`)
	opensOnLine     = regexp.MustCompile(`(?i)\b(?:curl|wget|aria2c|iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|start-bitstransfer|certutil|mshta|ncat|socat|scp|git\s+clone|pip3?\s+install|npm\s+i(?:nstall)?|npx)\s|\bfetch\s*\(|\brequests\s*\.\s*\w+\s*\(|/dev/(?:tcp|udp)/`)
	commentLine     = regexp.MustCompile(`(?i)^\s*(?:#|//|rem\s|<!--)`)
	fenceLine       = regexp.MustCompile("^[\\s>]*(?:[-*+]\\s+|\\d+[.)]\\s+)?(`{3,}|~{3,})")
	proseNames      = map[string]bool{".md": true, ".markdown": true, ".mdx": true, ".txt": true, ".rst": true, ".adoc": true}
)

// usedAddresses calls add for every known host and URL in the parts of a file that
// are code and that open a connection, with the line it is on. A program is one
// part, without its comment lines. In a text (Markdown and the like) each
// fenced block is a part, and so is each line outside one that gives a command.
func usedAddresses(name, text string, known func(kind domain.IndicatorKind, value string) bool, add func(kind domain.IndicatorKind, value string, line int)) {
	lines := strings.Split(strings.ReplaceAll(text, `\/`, "/"), "\n") // JSON may escape a slash
	if !proseNames[strings.ToLower(path.Ext(name))] {
		addressesOf(lines, 0, opensConnection, true, known, add)
		return
	}
	fence, from := "", 0
	for i, l := range lines {
		m := fenceLine.FindStringSubmatch(l)
		switch {
		case fence == "" && m != nil:
			fence, from = m[1], i+1
		case fence == "":
			addressesOf(lines[i:i+1], i, opensOnLine, false, known, add)
		case m != nil && strings.HasPrefix(m[1], fence):
			addressesOf(lines[from:i], from, opensConnection, true, known, add)
			fence = ""
		}
	}
	if fence != "" { // never closed: the rest is shown as code
		addressesOf(lines[from:], from, opensConnection, true, known, add)
	}
}

// addressesOf adds the known addresses of the lines when one of the lines opens
// a connection. The addresses come first: they are found quickly and most files
// have none, while the search for what opens a connection takes seconds in a
// large file.
func addressesOf(lines []string, first int, opens *regexp.Regexp, code bool, known func(kind domain.IndicatorKind, value string) bool, add func(kind domain.IndicatorKind, value string, line int)) {
	type use struct {
		kind  domain.IndicatorKind
		value string
		line  int
	}
	skip := func(l string) bool { return code && commentLine.MatchString(l) }
	var uses []use
	for i, l := range lines {
		eachAddress(l, func(kind domain.IndicatorKind, value string) {
			if known(kind, value) && !skip(l) {
				uses = append(uses, use{kind, value, first + i + 1})
			}
		})
	}
	if len(uses) == 0 || !slices.ContainsFunc(lines, func(l string) bool { return !skip(l) && opens.MatchString(l) }) {
		return
	}
	for _, u := range uses {
		add(u.kind, u.value, u.line)
	}
}

// eachAddress calls add for every host that a line names, with a scheme or
// not, and for every URL of it: the whole one, and each path above it, so that
// an indicator for a repository finds what is downloaded from it.
func eachAddress(l string, add func(kind domain.IndicatorKind, value string)) {
	for _, h := range strings.FieldsFunc(l, func(r rune) bool { return r != '.' && r != '-' && !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		if h = strings.Trim(h, ".-"); strings.Contains(h, ".") {
			add(domain.IndicatorHost, canonicalHost(h))
		}
	}
	take := func(host string, w *webRef) {
		add(domain.IndicatorHost, canonicalHost(host))
		if w == nil {
			return
		}
		address, query := canonicalURL(host, w)
		if query != "" {
			add(domain.IndicatorURL, address+"?"+query)
		}
		for a := address; strings.Contains(a, "/"); a = a[:strings.LastIndexByte(a, '/')] {
			add(domain.IndicatorURL, a)
		}
	}
	textDestinations(l, func(int) bool { return false }, take)
	// curl and wget take an address without a scheme.
	for tok := range strings.FieldsFuncSeq(l, func(r rune) bool { return unicode.IsSpace(r) || isFieldSep(r) }) {
		if tok = destToken(tok); strings.Contains(tok, "://") {
			continue
		}
		if host, _, tail, ok := splitBareHost(tok); ok && tail != "" {
			if w, ok := parseWebURL("https://" + tok); ok {
				take(host, &w)
			}
		}
	}
}
