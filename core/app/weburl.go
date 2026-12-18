package app

import (
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// The URL reader that flow control, the exfiltration detector and the
// package guard's source check share (B156, B218). It finds the host the way
// the clients that fetch a URL do, not the way net/url validates one: net/url
// refuses or misreads URLs that browsers, fetch and Python's urlsplit accept,
// and a URL with no host found is a destination nobody checks. A host in
// IPv4 shorthand ("2130706433") is the address it names (ipv4Host, B331).

// specialSchemes are the WHATWG special schemes with a network host: in
// them "\" is a path separator and the slashes after the scheme are optional.
var specialSchemes = map[string]bool{"http": true, "https": true, "ws": true, "wss": true, "ftp": true}

// webRef is a URL split into the parts flow and exfil check. Host is
// lowercased and percent-decoded; path, query and fragment are raw.
type webRef struct {
	scheme, user, pass, host, path, query, fragment string
	hasUser                                         bool // the authority has an "@"
	// alt is the host an RFC 3986 parser (Python's urlsplit, Go's net/url)
	// finds when it differs from the WHATWG host. Those parsers do not end the
	// authority at "\": "https://a.com\@b.com" is a.com to a browser and
	// b.com to Python.
	alt string
}

// parseWebURL reads raw as a WHATWG URL parser does, for the parts above.
// Unlike net/url it drops tabs and newlines, reads "\" as "/" in special
// schemes, accepts "https:host" and "https:\\host", reads a scheme-relative
// "//host" as https, and keeps invalid percent escapes ("/%zz") instead of
// failing. ok is false when raw is not an absolute or scheme-relative URL
// with a host.
func parseWebURL(raw string) (w webRef, ok bool) {
	s := strings.TrimFunc(raw, func(r rune) bool { return r <= ' ' })
	s = strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, s)
	special, relative := false, false
	rest := s
	if len(s) >= 2 && isSlash(s[0]) && isSlash(s[1]) {
		// Scheme-relative: the page's scheme, which is http or https.
		w.scheme, special, relative = "https", true, true
	} else {
		i := strings.IndexByte(s, ':')
		if i <= 0 || !isScheme(s[:i]) {
			return w, false
		}
		w.scheme, rest = strings.ToLower(s[:i]), s[i+1:]
		special = specialSchemes[w.scheme]
		if !special && !strings.HasPrefix(rest, "//") {
			return w, false // mailto:, urn:, javascript: have no host
		}
	}
	seps := "/?#"
	if special {
		rest, seps = strings.TrimLeft(rest, `/\`), `/?#\`
	} else {
		rest = rest[2:]
	}
	end := strings.IndexAny(rest, seps)
	if end < 0 {
		end = len(rest)
	}
	auth, tail := rest[:end], rest[end:]
	var port string
	w.user, w.pass, w.host, port = splitAuthority(auth)
	w.hasUser = strings.Contains(auth, "@")
	if !isPort(port) {
		w.host = ""
	}
	if special {
		// An RFC 3986 parser ends the authority only at / ? #.
		rfcEnd := strings.IndexAny(rest, "/?#")
		if rfcEnd < 0 {
			rfcEnd = len(rest)
		}
		if rfcEnd > end {
			if _, _, h, p := splitAuthority(rest[:rfcEnd]); h != "" && h != w.host && isPort(p) {
				w.alt = h
			}
		}
	}
	if w.host == "" {
		w.host, w.alt = w.alt, ""
	}
	if w.host == "" {
		return w, false
	}
	if relative && !strings.Contains(w.host, ".") && !strings.Contains(w.host, ":") {
		return w, false // "//comment" is not a host, nor "//2024"
	}
	if w.host, w.alt = ipv4Host(w.host), ipv4Host(w.alt); w.alt == w.host {
		w.alt = "" // "https://127.1\@2130706433" is one host
	}
	if i := strings.IndexByte(tail, '#'); i >= 0 {
		tail, w.fragment = tail[:i], tail[i+1:]
	}
	if i := strings.IndexByte(tail, '?'); i >= 0 {
		tail, w.query = tail[:i], tail[i+1:]
	}
	if special {
		tail = strings.ReplaceAll(tail, `\`, "/")
	}
	w.path = tail
	return w, true
}

// splitAuthority splits "user:pass@host:port". The host follows the last
// "@"; it is percent-decoded when the escapes are valid and lowercased.
func splitAuthority(auth string) (user, pass, host, port string) {
	if at := strings.LastIndexByte(auth, '@'); at >= 0 {
		user, auth = auth[:at], auth[at+1:]
		if i := strings.IndexByte(user, ':'); i >= 0 {
			user, pass = user[:i], user[i+1:]
		}
	}
	user, pass = lenientUnescape(user), lenientUnescape(pass)
	host = auth
	if strings.HasPrefix(host, "[") {
		j := strings.IndexByte(host, ']')
		if j < 0 || (j+1 < len(host) && host[j+1] != ':') {
			return user, pass, "", ""
		}
		host, port = host[1:j], strings.TrimPrefix(host[j+1:], ":")
		if a, err := netip.ParseAddr(host); err != nil || !a.Is6() {
			return user, pass, "", ""
		}
		return user, pass, strings.ToLower(host), port
	} else if i := strings.IndexByte(host, ':'); i >= 0 {
		host, port = host[:i], host[i+1:]
	}
	d, err := url.PathUnescape(host)
	if err != nil || strings.ContainsFunc(d, forbiddenDomainRune) {
		return user, pass, "", "" // WHATWG refuses the URL
	}
	return user, pass, strings.ToLower(d), port
}

// ipv4Host returns h in dotted-decimal form when it reads as an IPv4
// address the way clients read a host that ends in a number (B331): the
// WHATWG URL parser, and inet_aton behind getaddrinfo for RFC 3986 clients,
// take one to four parts in decimal, octal ("0177") or hex ("0x7f"), the
// last filling the bytes left ("127.1", "2130706433", "0x7f000001"), and a
// trailing dot. Any other h is returned as it is: a host that ends in a
// number but is no address ("1.2.3.4.5", "09.1.1.1") is refused by
// browsers and looked up as a name by other clients. A host written in
// fullwidth digits or with ideographic dots is mapped to ASCII first, as
// the IDNA mapping of the WHATWG parser does (B375).
func ipv4Host(h string) string {
	if !isASCII(h) {
		if folded := foldWide(h); folded != h {
			if ip := ipv4Host(folded); isIPv4(ip) {
				return ip
			}
		}
		return h
	}
	s := strings.TrimSuffix(h, ".")
	if last := s[strings.LastIndexByte(s, '.')+1:]; last == "" || last[0] < '0' || last[0] > '9' {
		return h // the last label is no number: a name
	}
	parts := strings.Split(s, ".")
	if len(parts) > 4 {
		return h
	}
	var v uint64
	for i, p := range parts {
		n, ok := ipv4Number(p)
		last := i == len(parts)-1
		if !ok || !last && n > 255 || last && n >= 1<<(8*(4-i)) {
			return h
		}
		if last {
			v |= n
		} else {
			v |= n << (8 * (3 - i))
		}
	}
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}).String()
}

func isIPv4(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4()
}

// foldWide maps the fullwidth ASCII forms (U+FF01 to U+FF5E) to ASCII and
// the dots UTS 46 maps to "." (U+3002, U+FF0E, U+FF61), the part of the
// IDNA mapping that makes an address of a host written in other characters.
func foldWide(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0xFF01 && r <= 0xFF5E:
			return r - 0xFEE0
		case r == 0x3002 || r == 0xFF61:
			return '.'
		}
		return r
	}, s)
}

// ipv4Number reads one part of an IPv4 host as WHATWG does: "0x" then hex,
// "0" then octal, else decimal; "0x" alone is 0.
func ipv4Number(p string) (uint64, bool) {
	base := 10
	switch {
	case len(p) >= 2 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X'):
		p, base = p[2:], 16
		if p == "" {
			return 0, true
		}
	case len(p) >= 2 && p[0] == '0':
		p, base = p[1:], 8
	}
	n, err := strconv.ParseUint(p, base, 64)
	return n, err == nil
}

// forbiddenDomainRune reports the WHATWG forbidden domain code points: a
// host holding one after percent-decoding is not a URL a client fetches.
func forbiddenDomainRune(r rune) bool {
	return r <= ' ' || r == 0x7f || strings.ContainsRune("#%/:<>?@[\\]^|", r)
}

// hosts returns the WHATWG host and, when it differs, the RFC 3986 one.
func (w webRef) hosts() []string {
	if w.alt != "" {
		return []string{w.host, w.alt}
	}
	return []string{w.host}
}

// queryValues parses the query as a server does: an invalid escape is kept
// as text instead of dropping the pair (url.ParseQuery drops it).
func (w webRef) queryValues() url.Values {
	q, _ := url.ParseQuery(fixEscapes(w.query))
	return q
}

// decodedPath is the path with valid escapes decoded.
func (w webRef) decodedPath() string { return lenientUnescape(w.path) }

func lenientUnescape(s string) string {
	d, err := url.PathUnescape(fixEscapes(s))
	if err != nil {
		return s
	}
	return d
}

// fixEscapes turns each "%" that does not start a valid escape into "%25",
// as WHATWG parsers leave such bytes in place.
func fixEscapes(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && (i+2 >= len(s) || !isHexRune(rune(s[i+1])) || !isHexRune(rune(s[i+2]))) {
			b.WriteString("%25")
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// hostOnAllowlist matches host against normalized allow entries. A host
// that is not a plain ASCII name or IP address (non-ASCII, a "%" or "/" left
// after decoding, the raw text of a URL that did not parse) is never on the
// allowlist: a suffix match on it could be fooled, and the client may map it
// to another host (IDNA).
func hostOnAllowlist(host string, allow []string) bool {
	return plainHost(host) && hostAllowed(host, allow)
}

func plainHost(h string) bool {
	if h == "" {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '.' && c != '_' {
			return false
		}
	}
	return true
}

func isSlash(c byte) bool { return c == '/' || c == '\\' }

// isScheme reports an RFC 3986 scheme: a letter, then letters, digits, + - .
func isScheme(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i] | 0x20 // ASCII lower case
		letter := c >= 'a' && c <= 'z'
		other := i > 0 && (s[i] >= '0' && s[i] <= '9' || s[i] == '+' || s[i] == '-' || s[i] == '.')
		if !letter && !other {
			return false
		}
	}
	return s != ""
}

func isPort(p string) bool {
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
	}
	return len(p) <= 5
}
