package main

import (
	"fmt"
	"regexp"
	"strings"
)

// The pages render on GitHub (GFM) and on the site (Python-Markdown), which
// disagree on a pipe inside a code span in a table: GFM needs `\|`,
// Python-Markdown prints the backslash. So a code span that holds a pipe
// or a backtick becomes <code> with every Markdown character written as an
// entity, and plain text escapes what either renderer would read as markup.

var (
	textEscaper = strings.NewReplacer(`\`, `\\`, "*", `\*`, "_", `\_`, "[", `\[`, "]", `\]`, "|", `\|`,
		"<", "&lt;", ">", "&gt;")
	codeEntities = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "|", "&#124;", "`", "&#96;",
		"*", "&#42;", "_", "&#95;", `\`, "&#92;", "[", "&#91;", "]", "&#93;")
)

var spaces = regexp.MustCompile(`\s+`)

// text escapes s for a table cell; whitespace runs become one space.
func text(s string) string {
	return textEscaper.Replace(spaces.ReplaceAllString(s, " "))
}

// code renders s as inline code that reads the same on GitHub and on the site.
func code(s string) string {
	if s == "" {
		return ""
	}
	if !strings.ContainsAny(s, "|`") && strings.TrimSpace(s) == s {
		return "`" + s + "`"
	}
	return "<code>" + codeEntities.Replace(s) + "</code>"
}

// cell renders prose for a table cell: `quoted` spans stay code, the rest
// is escaped text. An odd number of backticks leaves them all as text.
func cell(s string) string {
	parts := strings.Split(strings.TrimSpace(spaces.ReplaceAllString(s, " ")), "`")
	if len(parts)%2 == 0 {
		return text(strings.ReplaceAll(s, "`", "'"))
	}
	var b strings.Builder
	for i, p := range parts {
		if i%2 == 1 {
			b.WriteString(code(p))
		} else {
			b.WriteString(text(p))
		}
	}
	return b.String()
}

// table writes a Markdown table; the cells are already rendered.
func table(b *strings.Builder, head []string, rows [][]string) {
	b.WriteString("| " + strings.Join(head, " | ") + " |\n|")
	for range head {
		b.WriteString("---|")
	}
	b.WriteString("\n")
	for _, r := range rows {
		b.WriteString("| " + strings.Join(r, " | ") + " |\n")
	}
}

// link renders a link from a page in docs/reference/ to a file in the
// repository (the site build points it at GitHub).
func link(path string) string {
	return fmt.Sprintf("[`%s`](../../%s)", path, path)
}

// slug is the heading anchor GitHub and the site's toc extension both make
// for a heading of words, digits, hyphens and dots (a command, a proto type
// such as Outer.Inner): lower case, spaces as hyphens, dots dropped.
func slug(heading string) string {
	return slugger.Replace(strings.ToLower(heading))
}

var slugger = strings.NewReplacer(" ", "-", ".", "")

// page starts a generated page: the generated-file marker, the title and
// the paragraph that names its source.
func page(title, source, intro string) *strings.Builder {
	b := &strings.Builder{}
	fmt.Fprintf(b, "<!-- %s -->\n\n# %s\n\n%s\n\n", header, title, intro)
	fmt.Fprintf(b, "Generated from %s by [`hack/refgen`](../../hack/refgen/); "+
		"do not edit it by hand (see [References](README.md)).\n\n", source)
	return b
}
