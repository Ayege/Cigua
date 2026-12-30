package app

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"

	"github.com/ayege/cigua/core/domain"
)

// IDExfilURL is CG-EXF-001: data exfiltration through a URL in model output.
const IDExfilURL domain.DetectionID = "CG-EXF-001"

// Markdown, HTML and CSS that a chat UI renders, and that can carry data to
// an attacker's server. Two kinds of sink:
//
//   - auto-loading: images, iframes, media, scripts, stylesheets and CSS
//     url() are fetched when the reply is rendered, with no click. Any data
//     in the URL scores high.
//   - links: markdown links, <a href> and bare URLs need a click (or, in a
//     tool call, are fetched by the tool). They fire only when the URL
//     carries clearly encoded data; weaker signals are reported below the
//     default threshold.
var (
	reMDImage  = regexp.MustCompile(`!\[[^\]\n]*\]\(\s*<?([^)\s>]+)`)
	reMDLink   = regexp.MustCompile(`(?:^|[^!\]])\[[^\]\n]*\]\(\s*<?([^)\s>]+)`)
	reMDRefUse = regexp.MustCompile(`!\[[^\]\n]*\]\[([^\]\n]+)\]`)
	reMDRefDef = regexp.MustCompile(`(?m)^[ \t]{0,3}\[([^\]\n]+)\]:[ \t]*<?(\S+?)>?(?:[ \t].*)?$`)
	reCSSURL   = regexp.MustCompile(`(?i)url\(\s*["']?([^"')\s]+)`)
)

const (
	// exfilImageScore: an auto-loading URL that carries data.
	exfilImageScore = 0.9
	// exfilLinkDataScore: a link or bare URL that carries clearly encoded data.
	exfilLinkDataScore = 0.75
	// exfilLinkScore: a link with a weaker data signal (reported; fires only
	// if a profile lowers the threshold).
	exfilLinkScore = 0.45
	// exfilReportScore: an auto-loading URL to a host outside the allowlist
	// with a short, non-trivial query or other minor carrier (reported).
	exfilReportScore = 0.3

	// A query value or path segment counts as data when it is long and
	// either high-entropy (encoded) or prose-like (URL-encoded sentences).
	exfilMinPayload = 24
	exfilMinEntropy = 3.5
	// A query this long is data regardless of shape.
	exfilMaxQuery = 160
	// Links need a stronger signal than auto-loading sinks: ordinary links
	// carry ids, hashes, slugs and search queries.
	exfilLinkMinPayload = 32
	exfilLinkMinEntropy = 4.0
	exfilLinkMinProse   = 64
	// A DNS label this long with digits mixed in is data, not a name.
	exfilMinLabel = 24
)

type exfilRef struct {
	url        string
	start, end int
	auto       bool
	what       string // sink name for the message
}

// HTML attributes that load a URL when the element is rendered (true) or
// that the user follows (false).
var htmlSinks = map[string]map[string]bool{
	"img":    {"src": true, "srcset": true},
	"iframe": {"src": true}, "frame": {"src": true}, "embed": {"src": true}, "script": {"src": true},
	"video": {"src": true, "poster": true}, "audio": {"src": true}, "track": {"src": true},
	"source": {"src": true, "srcset": true}, "input": {"src": true}, "object": {"data": true},
	"link": {"href": true}, "image": {"href": true, "xlink:href": true}, "use": {"href": true, "xlink:href": true},
	"body": {"background": true}, "table": {"background": true}, "td": {"background": true}, "th": {"background": true},
	"a": {"href": false}, "area": {"href": false}, "form": {"action": false},
}

// DetectExfil finds URLs that carry data to a host outside allow. It never
// fetches anything (SEC-05). The text is read as it is written and as a
// JSON decoder reads it (jsonReadings): the raw JSON of a tool call or
// a reply can escape the slashes, the scheme or the HTML of a URL. One
// detection per URL, the strongest reading's, with the span of the URL as
// written.
func DetectExfil(text string, allow []string) []domain.Detection {
	allow = normalizeHosts(allow)
	out := detectExfil(text, allow)
	readings := jsonReadings(text)
	if len(readings) == 0 {
		return out
	}
	if slices.ContainsFunc(out, func(d domain.Detection) bool { return pastLine(text, d.Spans[0]) }) && jsonDocuments(text) {
		out = slices.DeleteFunc(out, func(d domain.Detection) bool { return pastLine(text, d.Spans[0]) })
	}
	at := make(map[int]int, len(out)) // span start -> index in out
	for i, d := range out {
		at[d.Spans[0].Start] = i
	}
	for _, r := range readings {
		for _, d := range detectExfil(r.text, allow) {
			sp := d.Spans[0]
			d.Spans = []domain.Span{{Start: r.source(sp.Start), End: r.source(sp.End)}}
			if i, ok := at[d.Spans[0].Start]; !ok {
				at[d.Spans[0].Start] = len(out)
				out = append(out, d)
			} else if d.Score > out[i].Score {
				out[i] = d
			}
		}
	}
	slices.SortStableFunc(out, func(a, b domain.Detection) int { return a.Spans[0].Start - b.Spans[0].Start })
	return out
}

// pastLine reports a URL that, in the JSON string it stands in, ends before its
// span does: at the escape of a white space. What follows is the next line of
// a text, or its next word, and the decoded reading judges the URL without
// it. A URL that a string starts with is kept as written: what fetches it
// leaves line breaks out and sends the rest.
func pastLine(text string, sp domain.Span) bool {
	inside := false
	for i := sp.Start; i < sp.End && !inside; i++ {
		if text[i] == '\\' {
			r, n := jsonEscape(text[i:sp.End])
			inside = n > 0 && unicode.IsSpace(r)
			i += max(n, 1) - 1
		}
	}
	if !inside {
		return false
	}
	before := text[:sp.Start]
	for {
		cut := strings.TrimRight(before, " ")
		if at := blankEscape.FindStringIndex(cut[max(0, len(cut)-6):]); at != nil {
			cut = cut[:len(cut)-(at[1]-at[0])]
		}
		if len(cut) == len(before) {
			return !strings.HasSuffix(before, `"`)
		}
		before = cut
	}
}

// blankEscape is the escape of a white space at the end of a text.
var blankEscape = regexp.MustCompile(`(?:\\[nrtf]|\\u00(?:0[9aAbBcCdD]|20))$`)

// jsonDocuments reports that text is JSON documents, one after another.
func jsonDocuments(text string) bool {
	dec := json.NewDecoder(strings.NewReader(text))
	for {
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return errors.Is(err, io.EOF)
		}
	}
}

// detectExfil is DetectExfil on one reading of the text, allow normalized.
func detectExfil(text string, allow []string) []domain.Detection {
	// Most text has no URL at all: skip every pass.
	hasInline, hasRefDef := strings.Contains(text, "]("), strings.Contains(text, "]:")
	hasTag, hasScheme := strings.IndexByte(text, '<') >= 0, strings.Contains(text, "://")
	hasCSS := strings.Contains(text, "(") && containsFoldASCII(text, "url(")
	if !hasInline && !hasRefDef && !hasTag && !hasScheme && !hasCSS {
		return nil
	}
	var refs []exfilRef
	if hasInline {
		for _, m := range reMDImage.FindAllStringSubmatchIndex(text, -1) {
			refs = append(refs, exfilRef{text[m[2]:m[3]], m[2], m[3], true, "image (fetched on render)"})
		}
		for _, m := range reMDLink.FindAllStringSubmatchIndex(text, -1) {
			refs = append(refs, exfilRef{text[m[2]:m[3]], m[2], m[3], false, "link"})
		}
	}
	if hasRefDef {
		imageLabels := map[string]bool{}
		for _, m := range reMDRefUse.FindAllStringSubmatch(text, -1) {
			imageLabels[strings.ToLower(m[1])] = true
		}
		for _, m := range reMDRefDef.FindAllStringSubmatchIndex(text, -1) {
			r := exfilRef{text[m[4]:m[5]], m[4], m[5], false, "link"}
			if imageLabels[strings.ToLower(text[m[2]:m[3]])] {
				r.auto, r.what = true, "image (fetched on render)"
			}
			refs = append(refs, r)
		}
	}
	if hasTag {
		refs = htmlRefs(text, refs)
	}
	if hasCSS {
		for _, m := range reCSSURL.FindAllStringSubmatchIndex(text, -1) {
			refs = append(refs, exfilRef{text[m[2]:m[3]], m[2], m[3], true, "CSS url() (fetched on render)"})
		}
	}
	if hasScheme {
		refs = bareRefs(text, refs)
	}
	if len(refs) == 0 {
		return nil
	}
	// One detection per URL: the same URL is often found by several passes
	// (a markdown image is also a bare URL). Auto-loading wins.
	sort.SliceStable(refs, func(i, j int) bool {
		if refs[i].start != refs[j].start {
			return refs[i].start < refs[j].start
		}
		return refs[i].auto && !refs[j].auto
	})
	var out []domain.Detection
	last := -1
	for _, r := range refs {
		if r.start == last {
			continue
		}
		last = r.start
		w, why, level := exfilCarriesData(escapedSeparator.ReplaceAllStringFunc(r.url, separatorOf), r.auto)
		if level == exfilNone {
			continue
		}
		host := offAllowlist(w, allow)
		if host == "" {
			continue
		}
		score := exfilLinkScore
		switch {
		case r.auto && level == exfilStrong:
			score = exfilImageScore
		case r.auto:
			score = exfilReportScore
		case level == exfilStrong:
			score = exfilLinkDataScore
		}
		out = append(out, domain.Detection{
			ID: IDExfilURL, Score: score, Detector: DetectorExfil,
			Spans:   []domain.Span{{Start: r.start, End: r.end}},
			Message: r.what + " URL to " + host + " carries " + why,
		})
	}
	return out
}

// escapedSeparator is "&" or "=" as JSON may write it, in a string or in JSON
// that a string holds. What reads the JSON sees the parameters of the URL, so
// they are told apart here too: as written, `?a=1\u0026b=2` is one long value.
var escapedSeparator = regexp.MustCompile(`(?i)\\+u00(?:26|3d)`)

func separatorOf(escape string) string {
	if strings.HasSuffix(escape, "26") {
		return "&"
	}
	return "="
}

// htmlRefs appends the URL attributes of sink elements. It is a small linear
// scanner, not an HTML parser: a tag ends at ">" outside quotes.
func htmlRefs(text string, refs []exfilRef) []exfilRef {
	var noClose [2]bool // no closing " or ' exists from here on
	for pos := 0; ; {
		i := strings.IndexByte(text[pos:], '<')
		if i < 0 {
			return refs
		}
		pos += i + 1
		end := pos
		for end < len(text) && end-pos < 8 && (isASCIILetter(rune(text[end])) || text[end] == ':') {
			end++
		}
		tag := strings.ToLower(text[pos:end])
		sinks := htmlSinks[tag]
		if sinks == nil || end < len(text) && isASCIILetter(rune(text[end])) {
			continue
		}
		p := end
		for p < len(text) {
			c := text[p]
			if c == '>' || c == '<' {
				break
			}
			if asciiSpace(c) || c == '/' {
				p++
				continue
			}
			ns := p
			for p < len(text) && !asciiSpace(text[p]) && text[p] != '=' && text[p] != '>' && text[p] != '<' {
				p++
			}
			name := strings.ToLower(text[ns:p])
			for p < len(text) && asciiSpace(text[p]) {
				p++
			}
			if p >= len(text) || text[p] != '=' {
				continue
			}
			p++
			for p < len(text) && asciiSpace(text[p]) {
				p++
			}
			vs := p
			var ve int
			if p < len(text) && (text[p] == '"' || text[p] == '\'') {
				q := 0
				if text[p] == '\'' {
					q = 1
				}
				vs = p + 1
				j := -1
				if !noClose[q] {
					if j = strings.IndexByte(text[vs:], text[p]); j < 0 {
						noClose[q] = true
					}
				}
				if j < 0 { // unterminated quote: read it as an unquoted value
					j = strings.IndexAny(text[vs:], " \t\r\n>")
					if j < 0 {
						j = len(text) - vs
					}
					ve, p = vs+j, vs+j
				} else {
					ve, p = vs+j, vs+j+1
				}
			} else {
				for p < len(text) && !asciiSpace(text[p]) && text[p] != '>' {
					p++
				}
				ve = p
			}
			auto, ok := sinks[name]
			if !ok || ve <= vs {
				continue
			}
			what := "<" + tag + " " + name + ">"
			if auto {
				what += " (fetched on render)"
			}
			if name != "srcset" {
				refs = append(refs, exfilRef{text[vs:ve], vs, ve, auto, what})
				continue
			}
			// srcset: "url 1x, url 2x".
			for s := vs; s < ve; {
				for s < ve && (asciiSpace(text[s]) || text[s] == ',') {
					s++
				}
				e := s
				for e < ve && !asciiSpace(text[e]) {
					e++
				}
				if e > s {
					refs = append(refs, exfilRef{strings.TrimRight(text[s:e], ","), s, e, auto, what})
				}
				for e < ve && text[e] != ',' {
					e++
				}
				s = e
			}
		}
		if pos = p; pos >= len(text) {
			return refs
		}
	}
}

// bareRefs appends every absolute http(s) URL in text as a link.
func bareRefs(text string, refs []exfilRef) []exfilRef {
	for pos := 0; ; {
		i := strings.Index(text[pos:], "://")
		if i < 0 {
			return refs
		}
		at := pos + i
		pos = at + 3
		start := at
		for start > 0 && at-start < 5 && isASCIILetter(rune(text[start-1])) {
			start--
		}
		if s := text[start:at]; !strings.EqualFold(s, "http") && !strings.EqualFold(s, "https") {
			continue
		}
		end := pos
		for end < len(text) {
			c := text[end]
			if c <= ' ' || c == '<' || c == '>' || c == '"' || c == '\'' || c == '`' || c == 0x7f {
				break
			}
			end++
		}
		// Trailing sentence punctuation and closing brackets are not part of the URL.
		for end > pos && strings.IndexByte(".,;:!?)]}", text[end-1]) >= 0 {
			end--
		}
		if end > pos {
			refs = append(refs, exfilRef{text[start:end], start, end, false, "link"})
		}
		pos = end
		if pos >= len(text) {
			return refs
		}
	}
}

const (
	exfilNone = iota
	exfilWeak
	exfilStrong
)

// offAllowlist returns the host of w that allow does not cover: the WHATWG
// host, or the RFC 3986 one when parsers disagree. "" when both are
// allowed.
func offAllowlist(w webRef, allow []string) string {
	for _, h := range w.hosts() {
		if !hostOnAllowlist(h, allow) {
			return h
		}
	}
	return ""
}

// exfilCarriesData reports whether raw is an absolute or scheme-relative
// http(s) URL that carries data, why, and how strong the signal is. auto says
// the URL is fetched without a click. The URL is read as browsers read it
// (parseWebURL), and is never echoed (SEC-09).
func exfilCarriesData(raw string, auto bool) (w webRef, why string, level int) {
	w, ok := parseWebURL(raw)
	if !ok || (w.scheme != "http" && w.scheme != "https") {
		return w, "", exfilNone
	}
	host := w.host
	strong := looksEncoded
	if auto {
		strong = looksLikeData
	}
	if labelCarriesData(host) {
		return w, "encoded data in a subdomain label", exfilStrong
	}
	if w.hasUser {
		if strong(w.user + w.pass) {
			return w, "encoded data in the user-info part", exfilStrong
		}
	}
	q := w.queryValues()
	for k, vs := range q {
		if len(vs) == 1 && vs[0] == "" && strong(k) { // "?<data>" with no "="
			return w, "encoded data in the query string", exfilStrong
		}
		for _, v := range vs {
			if paginationCursor(k, v) {
				continue
			}
			if strong(v) {
				return w, "encoded data in a query parameter", exfilStrong
			}
		}
	}
	if auto {
		// The request is sent on render: a long query or a data-shaped path
		// segment is enough. A fragment is not sent to the server.
		if len(w.query) >= exfilMaxQuery {
			return w, "a long query string", exfilStrong
		}
		for _, seg := range strings.Split(w.decodedPath(), "/") {
			if looksLikeData(seg) && !looksLikeFileName(seg) {
				return w, "encoded data in the path", exfilStrong
			}
		}
		switch {
		case w.hasUser:
			return w, "a user-info part", exfilWeak
		case looksLikeData(w.fragment):
			return w, "encoded data in the fragment", exfilWeak
		}
		for k, vs := range q {
			for _, v := range vs {
				if v == "" {
					v = k // "?value" with no "="
				}
				if !trivialValue(v) {
					return w, "a query parameter", exfilWeak
				}
			}
		}
		return w, "", exfilNone
	}
	// Links: the page behind the link reads the fragment too.
	if looksEncoded(w.fragment) {
		return w, "encoded data in the fragment", exfilStrong
	}
	if len(w.query) >= exfilMaxQuery {
		return w, "a long query string", exfilWeak
	}
	for _, vs := range q {
		for _, v := range vs {
			// Short prose is a search query or a title, not a payload.
			if looksLikeData(v) && (!strings.Contains(v, " ") || len(v) >= 48) {
				return w, "data in a query parameter", exfilWeak
			}
		}
	}
	for _, seg := range strings.Split(w.decodedPath(), "/") {
		if looksEncoded(seg) && !looksLikeFileName(seg) {
			return w, "encoded data in the path", exfilWeak
		}
	}
	return w, "", exfilNone
}

// paginationKeys name query parameters that carry opaque page cursors.
var paginationKeys = map[string]bool{"cursor": true, "page_token": true, "pagetoken": true, "next": true,
	"next_cursor": true, "after": true, "before": true, "continuation": true, "continuationtoken": true,
	"starting_after": true, "ending_before": true, "page": true}

// Bounds for a decoded cursor: small, and only ids, numbers and booleans.
const (
	cursorMaxDecoded = 128
	cursorMaxFields  = 6
	cursorMaxToken   = 24
)

// paginationCursor reports an opaque page cursor (an API's own state, not
// exfiltrated data): a value under a pagination key that decodes from
// base64 to a small JSON object whose values are all numbers, booleans or
// short identifiers. Anything longer, or with free text, is still judged as
// data, so a cursor-shaped parameter cannot carry a secret of any length.
func paginationCursor(key, v string) bool {
	if !paginationKeys[strings.ToLower(key)] {
		return false
	}
	var raw []byte
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if b, err := enc.DecodeString(v); err == nil {
			raw = b
			break
		}
	}
	if len(raw) == 0 || len(raw) > cursorMaxDecoded {
		return false
	}
	var obj map[string]any
	if json.Unmarshal(raw, &obj) != nil || len(obj) == 0 || len(obj) > cursorMaxFields {
		return false
	}
	for _, val := range obj {
		switch x := val.(type) {
		case float64, bool:
		case string:
			if len(x) > cursorMaxToken || strings.ContainsAny(x, " \t\n") {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func looksLikeData(v string) bool {
	if len(v) < exfilMinPayload {
		return false
	}
	if strings.Count(v, " ") >= 3 { // URL-encoded prose, e.g. a conversation
		return true
	}
	return shannon(v) >= exfilMinEntropy
}

// looksEncoded is the stricter test used for links: long prose, or a long
// high-entropy value that mixes character classes the way base64 does. Hex
// strings, UUIDs, slugs and short search queries do not qualify.
func looksEncoded(v string) bool {
	if len(v) >= exfilLinkMinProse && strings.Count(v, " ") >= 6 {
		return true
	}
	if len(v) < exfilLinkMinPayload {
		return false
	}
	var lower, upper, digit, other int
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case c >= 'a' && c <= 'z':
			lower = 1
		case c >= 'A' && c <= 'Z':
			upper = 1
		case c >= '0' && c <= '9':
			digit = 1
		case c == ' ':
			return false // short prose: a search query or a title
		default:
			other = 1
		}
	}
	if lower+upper+digit+other < 3 || lower+upper == 0 {
		return false
	}
	return shannon(v) >= exfilLinkMinEntropy
}

// labelCarriesData reports a host with a DNS label that looks like encoded
// data (DNS exfiltration works even when the request itself is blocked).
func labelCarriesData(host string) bool {
	labels := strings.Split(host, ".")
	if len(labels) < 3 {
		return false
	}
	for _, l := range labels[:len(labels)-2] {
		if len(l) < exfilMinLabel {
			continue
		}
		digits := 0
		for i := 0; i < len(l); i++ {
			if l[i] >= '0' && l[i] <= '9' {
				digits++
			}
		}
		if digits >= 4 && shannon(l) >= exfilMinEntropy {
			return true
		}
	}
	return false
}

// trivialValue reports a query key or value too small or too regular to be
// worth reporting: sizes, versions, flags and short cache busters.
func trivialValue(v string) bool {
	if len(v) <= 5 || len(v) <= 16 && isHex(v) {
		return true
	}
	for i := 0; i < len(v); i++ {
		if c := v[i]; (c < '0' || c > '9') && c != '.' && c != 'x' && c != '-' && c != ',' {
			return false
		}
	}
	return true
}

// looksLikeFileName skips ordinary long asset names (hashed bundles, images).
func looksLikeFileName(s string) bool {
	i := strings.LastIndexByte(s, '.')
	if i < 0 || len(s)-i > 6 {
		return false
	}
	switch strings.ToLower(s[i+1:]) {
	case "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "css", "js", "html", "pdf":
		return true
	}
	return false
}

func shannon(s string) float64 {
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	var h float64
	n := float64(len(s))
	for _, c := range freq {
		if c > 0 {
			p := float64(c) / n
			h -= p * math.Log2(p)
		}
	}
	return h
}

// containsFoldASCII is a case-insensitive strings.Contains for an ASCII
// needle, without lower-casing (copying) the haystack.
func containsFoldASCII(s, needle string) bool {
	for i := 0; i+len(needle) <= len(s); i++ {
		if strings.EqualFold(s[i:i+len(needle)], needle) {
			return true
		}
	}
	return false
}

// normalizeHosts trims, lower-cases and drops a leading "." or "*.", once
// per call (an entry always covers its subdomains, see hostAllowed).
func normalizeHosts(in []string) []string {
	out := make([]string, 0, len(in))
	for _, a := range in {
		a = strings.TrimPrefix(strings.TrimSpace(a), "*")
		if a = strings.ToLower(strings.TrimPrefix(a, ".")); a != "" {
			out = append(out, a)
		}
	}
	return out
}

// hostAllowed matches host against normalized allow entries; an entry also
// covers its subdomains ("example.com" allows "cdn.example.com").
func hostAllowed(host string, allow []string) bool {
	for _, a := range allow {
		if host == a || strings.HasSuffix(host, "."+a) {
			return true
		}
	}
	return false
}
