package app

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The first reading of destinations, numbers and fields, on regular
// expressions and whole slices. It was correct and slow; the readers that
// replaced it must give the same answer for every input
// (TestDestinationsReadAsBefore, FuzzDestinationsReadAsBefore).

type oracleRef struct {
	host string
	url  *webRef
}

var oracleURLStartRE = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*:[/\\]{2}|(?:https?|wss?|ftp):|(?:^|[=("'<\[|])[/\\]{2}`)

var oracleBareHostRE = regexp.MustCompile(`^((?:[\p{L}\p{N}](?:[\p{L}\p{N}-]*[\p{L}\p{N}])?\.)+(?:[\p{L}\p{N}](?:[\p{L}\p{N}-]*[\p{L}\p{N}])?))(:\d+)?([/?#].*)?$`)

func oracleRefs(args map[string]any) []oracleRef {
	var out []oracleRef
	addTok := func(tok string, whole, fallback bool) {
		if tok = oracleDestToken(tok); tok == "" {
			return
		}
		if w, ok := parseWebURL(tok); ok {
			for _, h := range w.hosts() {
				out = append(out, oracleRef{host: h, url: &w})
			}
		} else if h := oracleHostOf(tok, whole); h != "" {
			out = append(out, oracleRef{host: h})
		} else if fallback && strings.Contains(tok, "://") {
			out = append(out, oracleRef{host: strings.ToLower(tok)})
		}
	}
	for _, k := range sortedArgNames(args) {
		walkLeaves(args[k], func(v any) {
			s, ok := v.(string)
			if !ok {
				return
			}
			if w := strings.Map(dropTabNewline, strings.TrimSpace(s)); w != "" && !strings.ContainsFunc(w, unicode.IsSpace) {
				addTok(w, true, false)
			}
			words := strings.Fields(s)
			for _, w := range words {
				addTok(w, len(words) == 1, false)
				toks := oracleFields(w)
				for _, tok := range toks {
					addTok(tok, len(words) == 1 && len(toks) == 1, true)
				}
			}
		})
	}
	return out
}

func oracleDestToken(tok string) string {
	if loc := oracleURLStartRE.FindStringIndex(tok); loc != nil {
		if j := strings.LastIndexAny(tok[:loc[0]+1], `=("'<[|`); j >= 0 {
			tok = tok[j+1:]
		}
	} else if j := strings.LastIndexByte(tok, '='); j >= 0 && j+1 < len(tok) && !strings.ContainsAny(tok[:j], "?#") {
		tok = tok[j+1:] // "host=evil.com", but not "evil.com?x=1"
	}
	return strings.TrimRight(tok, ".:!?*,;)]}>\"'")
}

func oracleHostOf(tok string, whole bool) string {
	tok = strings.ToLower(tok)
	if isMail(tok) {
		return mailDomain(tok)
	}
	if h := urlHost(tok); h != "" {
		return h
	}
	return oracleBareHost(tok, whole)
}

func oracleBareHost(tok string, whole bool) string {
	m := oracleBareHostRE.FindStringSubmatch(tok)
	if m == nil {
		return ""
	}
	host := m[1]
	if isIPv4(host) {
		return host
	}
	if ip := ipv4Host(host); ip != host {
		// Shorthand ("127.1", "0x7f.1") with no scheme: prose has many
		// numbers like it (3.5/5, 4.5/5.0, 1.2), so only a port or a path
		// that is more than numbers marks it as a host.
		if m[2] != "" || m[3] == "/" || strings.HasPrefix(m[3], "/") && strings.Trim(m[3], "/.0123456789") != "" {
			return ip
		}
		return ""
	}
	tld := host[strings.LastIndexByte(host, '.')+1:]
	switch {
	case strings.HasPrefix(tld, "xn--") || !isASCII(tld) && isLetters(tld):
		return host // an IDN TLD
	case len(tld) < 2 || !isLetters(tld): // version numbers, "e.g"
		return ""
	case genericTLDs[tld], strings.HasPrefix(host, "www."), m[2] != "", strings.HasPrefix(m[3], "/"):
		return host
	case whole && !fileExt[tld]:
		return host
	}
	return ""
}

func oracleEgress(entries []string, args map[string]any) (dests, off []string) {
	hosts, scoped := egressAllowlist(entries)
	seen, offSeen := map[string]bool{}, map[string]bool{}
	for _, r := range oracleRefs(args) {
		if !seen[r.host] {
			seen[r.host] = true
			dests = append(dests, r.host)
		}
		if hostOnAllowlist(r.host, hosts) || r.url != nil && inEgressScope(r.host, *r.url, scoped) {
			continue
		}
		if !offSeen[r.host] {
			offSeen[r.host] = true
			off = append(off, r.host)
		}
	}
	return dests, off
}

func oracleFields(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune("\"'`()[]{}<>,;", r)
	})
}

func oracleExplainFields(c string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(c, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(",;|\"'`()[]{}<>", r)
	}) {
		if f = trimPunct(f); f != "" {
			out = append(out, oracleCanonNumber(f))
		}
	}
	return out
}

func oracleNumberCore(s string) string {
	s = strings.Trim(s, "$€£¥%")
	return strings.NewReplacer(",", "", "_", "").Replace(s)
}

func oracleCanonNumber(s string) string {
	core := oracleNumberCore(s)
	if !numberRE.MatchString(core) {
		return s
	}
	f, err := strconv.ParseFloat(core, 64)
	if err != nil {
		return s
	}
	return strconv.FormatFloat(f, 'f', -1, 64)
}

func oracleNormText(s string) string {
	for range maxNormPasses {
		n := normPass(s)
		if n == s || isASCII(n) && !strings.ContainsFunc(n, unicode.IsUpper) {
			return n
		}
		s = n
	}
	return s
}

func oracleIDWindows(s string) []string {
	var out []string
	for _, run := range strings.FieldsFunc(s, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(" -._/:()+", r)
	}) {
		c := strings.Map(func(r rune) rune {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				return r
			}
			return -1
		}, run)
		if utf8.RuneCountInString(c) < windowLen || digits(c) < 2 {
			continue
		}
		rs := []rune(c)
		for i := 0; i+windowLen <= len(rs); i++ {
			w := string(rs[i : i+windowLen])
			if digits(w) >= 2 && oracleDistinct(w) >= 4 {
				out = append(out, w)
			}
		}
	}
	return out
}

func oracleDistinct(s string) int {
	m := map[rune]bool{}
	for _, r := range s {
		m[r] = true
	}
	return len(m)
}
