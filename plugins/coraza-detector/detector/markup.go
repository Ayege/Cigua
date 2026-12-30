package detector

import (
	"regexp"
	"strings"
)

// The rules for scripts match markup by its look: any comment of a page, a
// table with a style, a word in angle brackets. A value adds a script to a page
// only through an element or an attribute that can run one, or a mark that
// changes how what follows is read (Nadji, Saxena and Song, NDSS 2009; Samuel,
// Saxena and Song, CCS 2011). markupRest takes out, in a tool call, the marks
// that can do neither. The words between them stay, and so does every element
// and attribute that is not listed here.

// markupRest returns v without comment marks, elements that run nothing and
// brackets that begin no element.
func markupRest(v string) string {
	v = namespaceWord.ReplaceAllString(v, "${1}_${2}")
	if !strings.Contains(v, "<") {
		return v
	}
	var b strings.Builder
	last := 0
	open, ends := false, strings.LastIndex(v, "-->") // of a comment
	drop := func(from, to int) {
		b.WriteString(v[last:from])
		b.WriteByte(' ')
		last = to
	}
	for i := 0; i < len(v); {
		step := strings.IndexAny(v[i:], "<-")
		if step < 0 {
			break
		}
		if i += step; v[i] == '-' {
			if open && strings.HasPrefix(v[i:], "-->") {
				open = false
				drop(i, i+3)
				i += 2
			}
			i++
			continue
		}
		rest := v[i+1:]
		if n := strings.IndexByte(rest, '<'); n >= 0 {
			rest = rest[:n]
		}
		// A comment that the value does not end hides what the page has behind
		// it. The start of a condition of Internet Explorer and of a directive
		// for the server is no comment.
		if strings.HasPrefix(rest, "!--") && i < ends && !strings.HasPrefix(rest, "!--[") && !strings.HasPrefix(rest, "!--#") {
			open = true
			drop(i, i+4)
			i += 4
			continue
		}
		if m := inertTag.FindStringSubmatch(rest); m != nil && !activeTags[strings.ToLower(m[1])] {
			drop(i, i+1+len(m[0]))
			i += 1 + len(m[0])
			continue
		}
		if declaration.MatchString(rest) {
			drop(i, i+1)
			i++
			continue
		}
		if name := strings.TrimLeft(rest, " \t\r\n"); name == "" || strings.IndexByte("(=-[]>'\"*|.,:;$+~^)0123456789", name[0]) >= 0 && name == rest ||
			name != rest && spacedWord.MatchString(name) && !activeTags[strings.ToLower(tagName.FindString(name))] {
			drop(i, i+1) // no element begins here
		}
		i++
	}
	b.WriteString(v[last:])
	return b.String()
}

var (
	// declaration is the first line of a document, also as the start of a
	// pattern for one.
	declaration = regexp.MustCompile(`^(?:\\?\?xml(?:[\\|)\]"']|[ \t]+(?:version|encoding|standalone)\b[^<>&%\\]*(?:>|$))|!(?i:doctype)(?:[ \t]+(?i:html)[ \t]*>|\\))`)
	// namespaceWord names a language or an attribute without being one. A path
	// that ends in .xhtml stays: a page of a server that runs what it is sent.
	namespaceWord = regexp.MustCompile(`(?i)(^|[^\w.])(?:xhtml\b|xmlns(\s*(?:[^\w\s:=]|$)))`)
	spacedWord    = regexp.MustCompile(`^[A-Za-z][\w-]*(?:[^\w:-]|$)`)
	tagName       = regexp.MustCompile(`^[\w-]+`)
	// inertTag is an element, from behind its bracket, whose attributes only
	// say how it looks and where it leads. Nothing in it is encoded, and no
	// value has a brace, which a script library can read as code.
	inertTag = regexp.MustCompile(`^/?([A-Za-z][\w-]*)(?:\s+(?:` +
		`(?i:id|title|alt|width|height|align|valign|target|rel|lang|dir|role|colspan|rowspan|scope|border|cellpadding|cellspacing|bgcolor|color|aria-[a-z]+)\s*=\s*(?:\\?"[^"<>&%\\{}` + "`" + `]*%?\\?"|'[^'<>&%\\{}` + "`" + `]*%?'|[\w#.-]+%?)|` +
		`(?i:class)\s*=\s*(?:"[\w\s-]*"|'[\w\s-]*'|[\w-]+)|` +
		`(?i:style)\s*=\s*(?:\\?"(?:[\w\s:;.,#!-]|%[ ;])*%?\\?"|'(?:[\w\s:;.,#!-]|%[ ;])*%?')|` +
		`(?i:href)\s*=\s*(?:"` + inertLink + `"|'` + inertLink + `')|` +
		`(?i:src)\s*=\s*["']/?[\w.-][\w./-]*["']))*\s*/?>`)
	// activeTags run or load something by themselves, or change how the text
	// behind them is read.
	activeTags = set("script style iframe frame frameset noscript template xmp plaintext textarea title noembed noframes listing svg math object embed applet base link meta " +
		"set animate animatetransform animatemotion animatecolor use image foreignobject handler listener portal bgsound layer ilayer xml import comment isindex marquee html body head form dialog")
)

const inertLink = `(?:https?://[\w.:/?=#@+~,;-]*|mailto:[\w.@+-]*|[\w./?=#@+~,-]*)`
