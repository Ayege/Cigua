package guard

import (
	"html"
	"regexp"
	"strings"
	"unicode/utf8"
)

// HTML no extractor serves is let through only when the detectors read all
// of its markup as its reader does. readMarkup decides that: whatever it
// cannot decode, or that is another format under an HTML label, stays
// refused.

var (
	metaTag = regexp.MustCompile(`<\s*meta\b`)
	xmlDecl = regexp.MustCompile(`^\s*<\?xml[^>]*?\sencoding\s*=\s*["']([^"']*)`)
	// charsetParam finds the charset of a media type or of a meta tag, with
	// the RFC 2231 forms of a parameter (charset*=, charset*0=).
	charsetParam = regexp.MustCompile(`charset[*\d]*\s*=[\s"']*([^\s"'<>;,/&\\]+)`)
)

// readMarkup returns the text of an HTML part whose declared media type,
// with its parameters, is mediaType, or why the guard cannot tell that this
// is the text a reader gets: the charset is not one it decodes, two
// declarations read the bytes differently, or the bytes are (also) a file of
// another format.
func readMarkup(data []byte, mediaType string) (text, why string) {
	text, wide := string(data), false
	if !isText(data) {
		if text, wide = wideText(data); !wide {
			return "", "its bytes are not text in a charset the guard decodes"
		}
	} else if width, _, _ := wideEncoding(data); width > 0 {
		return "", "its first bytes say UTF-16 or UTF-32, the rest does not"
	}
	text = strings.TrimPrefix(text, "\ufeff")
	switch {
	case strings.Contains(text[:min(len(text), 1024)], "%PDF-"):
		return "", "it is also a PDF" // PDF readers skip up to 1024 bytes before the header
	case strings.Contains(text, "PK\x03\x04"), strings.Contains(text, "PK\x05\x06"):
		return "", "it is also a ZIP archive" // read from its end, whatever comes first
	case strings.IndexByte(text, 0) >= 0:
		return "", "it holds NUL characters, which HTML readers drop"
	}
	switch root, entities := rootElement(text); {
	case entities:
		return "", "its doctype has an internal subset, which can declare entities"
	case root == "svg":
		return "", "it is an SVG image"
	}
	labels := charsets(mediaType, text)
	if len(labels) == 0 {
		labels = []string{"utf-8"}
	}
	// Read once: a page can declare its charset many thousands of times.
	latin, valid, ascii := false, utf8.Valid(data), isASCII(data)
	for _, l := range labels {
		ok := false
		switch charsetOf(l) {
		case charsetUTF8:
			ok = wide || valid
		case charsetWide:
			ok = wide
		case charsetLatin:
			ok, latin = !wide, true
		case charsetASCII:
			ok = !wide && ascii
		}
		if !ok {
			return "", "the guard cannot read it in its declared charset (" + l[:min(len(l), 40)] + ")"
		}
	}
	if latin && !valid {
		text = decodeLatin(data)
	}
	return text, ""
}

// charsets lists the charsets that a media type, the XML declaration and
// every meta tag of text name, in lower case.
func charsets(mediaType, text string) []string {
	var out []string
	add := func(s string) {
		for _, m := range charsetParam.FindAllStringSubmatch(s, -1) {
			out = append(out, m[1])
		}
	}
	add(strings.ToLower(mediaType))
	low := strings.ToLower(text)
	if m := xmlDecl.FindStringSubmatch(low); m != nil {
		out = append(out, strings.TrimSpace(m[1]))
	}
	end := 0
	for _, at := range metaTag.FindAllStringIndex(low, -1) {
		if at[0] < end {
			continue // inside the last tag read: its quotes hold it
		}
		end = at[1] + tagEnd(low[at[1]:])
		add(html.UnescapeString(low[at[0]:end]))
	}
	return out
}

// tagEnd is where the tag whose attributes s starts with ends: a ">" outside
// quotes, or all of s when there is none.
func tagEnd(s string) int {
	quote := byte(0)
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '>':
			return i
		}
	}
	return len(s)
}

// How the guard reads a charset.
type charsetKind int

const (
	charsetUnknown charsetKind = iota // not decoded: UTF-7, ISO-2022-*, HZ, EBCDIC, a name it does not know
	charsetUTF8
	charsetWide  // UTF-16 or UTF-32: read as the bytes say (wideText)
	charsetLatin // Windows-1252 and ISO-8859-1 or -15: one byte, one letter
	charsetASCII // others that hold ASCII as it is: read only when all bytes are ASCII
)

func charsetOf(label string) charsetKind {
	l := strings.ReplaceAll(label, "_", "-")
	switch l {
	case "utf-8", "utf8", "unicode-1-1-utf-8":
		return charsetUTF8
	case "utf-16", "utf-16le", "utf-16be", "utf-32", "utf-32le", "utf-32be", "unicode":
		return charsetWide
	case "iso-8859-1", "iso8859-1", "latin1", "latin-1", "l1", "iso-8859-15", "iso8859-15", "windows-1252", "cp1252", "x-cp1252", "us-ascii", "ascii":
		return charsetLatin
	case "gbk", "gb2312", "gb18030", "big5", "big5-hkscs", "euc-jp", "euc-kr", "ks-c-5601-1987", "shift-jis", "sjis", "x-sjis", "windows-31j", "windows-874", "tis-620", "macintosh":
		return charsetASCII
	}
	for _, p := range []string{"iso-8859-", "iso8859-", "windows-125", "cp125", "koi8-"} {
		if strings.HasPrefix(l, p) {
			return charsetASCII
		}
	}
	return charsetUnknown
}

// latinHigh are the characters of Windows-1252 at 0x80 to 0x9f; readers use
// them for ISO-8859-1 too (WHATWG Encoding).
var latinHigh = []rune("\u20ac\u0081\u201a\u0192\u201e\u2026\u2020\u2021\u02c6\u2030\u0160\u2039\u0152\u008d\u017d\u008f" +
	"\u0090\u2018\u2019\u201c\u201d\u2022\u2013\u2014\u02dc\u2122\u0161\u203a\u0153\u009d\u017e\u0178")

func decodeLatin(data []byte) string {
	var b strings.Builder
	b.Grow(len(data) + len(data)/8)
	for _, c := range data {
		if c >= 0x80 && c < 0xa0 {
			b.WriteRune(latinHigh[c-0x80])
			continue
		}
		b.WriteRune(rune(c))
	}
	return b.String()
}

// rootElement is the local name, in lower case, of the first element of
// markup, after white space, comments, processing instructions and a
// doctype, as an XML reader finds the root; "" when something else comes
// first. subset reports a doctype with an internal subset ("[...]").
func rootElement(s string) (name string, subset bool) {
	for {
		s = strings.TrimLeft(s, " \t\r\n\f") // the front only: each turn costs what it consumes
		var end string
		switch {
		case strings.HasPrefix(s, "<!--"):
			s, end = s[len("<!--"):], "-->"
		case strings.HasPrefix(s, "<?"):
			end = "?>"
		case strings.HasPrefix(s, "<!"):
			at := tagEnd(s)
			if strings.Contains(s[:at], "[") {
				return "", true
			}
			s = s[min(at+1, len(s)):]
			continue
		case strings.HasPrefix(s, "<"):
			name := s[1:]
			if i := strings.IndexAny(name, " \t\r\n/>"); i >= 0 {
				name = name[:i]
			}
			return strings.ToLower(name[strings.LastIndexByte(name, ':')+1:]), false
		default:
			return "", false
		}
		_, rest, ok := strings.Cut(s, end)
		if !ok {
			return "", false
		}
		s = rest
	}
}
