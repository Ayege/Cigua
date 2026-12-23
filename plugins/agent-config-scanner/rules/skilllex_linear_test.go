package rules

import (
	"testing"
	"time"
)

// lexShapes are texts of a size in bytes that the tokenizer could read again and again: an opener that nothing
// closes, repeated on one line or on many, for every construct that looks ahead to the end of a line or of the text.
var lexShapes = map[string]struct {
	lang flowLang
	make func(size int) string
}{
	"js templates nested deep":          {langJS, func(n int) string { return "`" + fill("${`", n) }},
	"js code parts of a template":       {langJS, func(n int) string { return "`" + fill("${", n) }},
	"js block comment openers":          {langJS, func(n int) string { return fill("/* ", n) }},
	"js single quotes on a line":        {langJS, func(n int) string { return fill("'", n) }},
	"js double quotes on a line":        {langJS, func(n int) string { return fill("\"", n) }},
	"js strings with no end":            {langJS, func(n int) string { return fill("'x\n", n) }},
	"js backticks on lines":             {langJS, func(n int) string { return fill("`\n", n) }},
	"js tag openers":                    {langJS, func(n int) string { return "x=" + fill("<a ", n) }},
	"js tag openers with a value":       {langJS, func(n int) string { return "x=" + fill("<a b='", n) }},
	"js tags with a closing tag":        {langJS, func(n int) string { return "x=" + fill("<a>", n) + "</a>" }},
	"js casts with a closing tag":       {langJS, func(n int) string { return fill("x=<T,>(a)=>a;", n) + "</T>" }},
	"js casts with code after them":     {langJS, func(n int) string { return fill("x = <any>y; f('a');\n", n) + "// </any>\n" }},
	"js children of an element":         {langJS, func(n int) string { return "x=<a>" + fill("it's {t} ", n) + "</a>" }},
	"js regex class openers":            {langJS, func(n int) string { return fill("(/[", n) }},
	"js regexes after a brace":          {langJS, func(n int) string { return fill("}/x/", n) }},
	"js regexes in doubt":               {langJS, func(n int) string { return fill("}/'/", n) }},
	"js slashes after a brace":          {langJS, func(n int) string { return "}" + fill("/", n) }},
	"js braces and slashes":             {langJS, func(n int) string { return fill("}/", n) }},
	"js bangs before a slash on lines":  {langJS, func(n int) string { return fill("x\n!/", n) }},
	"js spreads before a slash":         {langJS, func(n int) string { return fill("[...typeof /", n) }},
	"js HTML comment openers on a line": {langJS, func(n int) string { return fill("<!--", n) }},
	"js HTML comment openers on lines":  {langJS, func(n int) string { return fill("<!-- '\n", n) }},
	"js HTML comment ends on lines":     {langJS, func(n int) string { return fill("--> '\n", n) }},
	"js one line of code":               {langJS, func(n int) string { return fill("a=b+c;", n) }},
	"js open parentheses":               {langJS, func(n int) string { return fill("(", n) }},
	"js escapes of a name":              {langJS, func(n int) string { return fill("\\u0065", n) }},
	"js spaces that are no ASCII":       {langJS, func(n int) string { return fill("typeof\u00a0/", n) }},
	"php attribute openers on a line":   {langPHP, func(n int) string { return "<?php\n" + fill("#[", n) }},
	"php attributes on lines":           {langPHP, func(n int) string { return "<?php\n" + fill("#[A('x')]\n", n) }},
	"php heredoc openers on lines":      {langPHP, func(n int) string { return "<?php\n" + fill("<<<EOT\n", n) }},
	"php heredoc openers on a line":     {langPHP, func(n int) string { return "<?php\n" + fill("<<<EOT ", n) }},
	"php heredocs":                      {langPHP, func(n int) string { return "<?php\n" + fill("$a=<<<EOT\nx\nEOT;\n", n) }},
	"php a heredoc with no end":         {langPHP, func(n int) string { return "<?php\n$a=<<<EOT\n" + fill("EOTX\n", n) }},
	"php code parts of a string":        {langPHP, func(n int) string { return "<?php\n\"" + fill("{$", n) }},
	"php single quotes":                 {langPHP, func(n int) string { return "<?php\n" + fill("'", n) }},
	"php double quotes":                 {langPHP, func(n int) string { return "<?php\n" + fill("\"", n) }},
	"php block comment openers":         {langPHP, func(n int) string { return "<?php\n" + fill("/* ", n) }},
	"php tags":                          {langPHP, func(n int) string { return fill("?><?", n) }},
	"php short tags that look like xml": {langPHP, func(n int) string { return fill("<?xml ?>", n) }},
	"php tags in comments":              {langPHP, func(n int) string { return "<?php\n" + fill("// ?> <?php\n", n) }},
	"php hash comments on a line":       {langPHP, func(n int) string { return "<?php\n" + fill("# ", n) }},
}

// The tokenizer reads a megabyte of every shape in a time that grows with its length. It is timed alone, because the
// rules that read what it writes take a hundred times as long a byte and would hide a square in it; a text of 5 MiB,
// the largest file that is read, would then take minutes.
func TestTokenizerIsLinear(t *testing.T) {
	sizes := linearSizes{first: 64 << 10, floor: 1 << 20, largest: 1 << 20}
	if raceBuild {
		sizes = linearSizes{first: 16 << 10, floor: 256 << 10, largest: 256 << 10}
	}
	for name, shape := range lexShapes {
		t.Run(name, func(t *testing.T) {
			linearIn(t, sizes, func(size int) time.Duration {
				text := []byte(shape.make(size))
				best := time.Duration(1 << 62)
				for i := 0; i < 3; i++ {
					start := time.Now()
					flowReadings(text, shape.lang, jsxMaybe)
					best = min(best, time.Since(start))
				}
				return best
			})
		})
	}
}
