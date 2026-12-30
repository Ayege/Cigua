package detector

import (
	"regexp"
	"slices"
	"strings"

	"github.com/ayege/cigua/core/domain"
)

// A rule for commands or for program text matches a value by a mark of the
// language. Where the language takes no line with that value in it, the mark
// runs nothing: a shell and PHP both read the whole text before they run its
// first command. This file holds what is an error to a shell, to PHP and to
// JavaScript, and the expressions of build files and pages that only the
// program that wrote them reads.

// windowsRules are the CRS rules in the family of commands (932) that match
// cmd.exe and PowerShell. Those have another syntax than domain.ShellRefuses
// reads.
var windowsRules = map[string]bool{"932110": true, "932115": true, "932120": true, "932125": true, "932140": true, "932370": true, "932380": true}

// shellRefuses reports whether a shell refuses v in each encoding that is on it.
func shellRefuses(v string) bool {
	return !slices.ContainsFunc(readings(v), func(r string) bool { return !domain.ShellRefuses(r) })
}

// codeRefuses reports whether v has a mark that PHP and JavaScript take only in
// a string, a comment or a pattern, and none of those: a group of a regular
// expression, a backslash before a mark.
func codeRefuses(v string) bool {
	if strings.ContainsAny(v, "'\"`#/%\n\r") || strings.Contains(v, "<?") || strings.Contains(v, "?>") {
		return false
	}
	return refusedMark.MatchString(v)
}

var refusedMark = regexp.MustCompile(`\(\?[:=!<>]|\\[-.()\[\]{}|*+?^$;,]`)

var (
	// buildExpression is ${{ x }} of a workflow, which a shell refuses as a bad
	// substitution. Only names of the contexts a workflow has, constants, their
	// comparison and the functions of the language: another engine that reads
	// the same braces has none of these names.
	buildExpression = regexp.MustCompile(`\$\{\{\s*` + buildTerm + `(?:\s*(?:\|\||&&|[!=<>]=|[<>])\s*` + buildTerm + `)*\s*\}\}`)
	// shortcode is {{< x >}} and {{% x %}} of Hugo, which begin with an operator
	// to every engine that would run what is inside.
	shortcode = regexp.MustCompile(`\{\{(?:<[^{}<>]*>|%[^{}%]*%)\}\}`)
	// counter is $((i+1)): a variable and a number. $((7*7)) is a probe, and
	// an index can hold a substitution.
	counter = regexp.MustCompile(`\$\(\(\s*\$?[A-Za-z_]\w*(?:\s*[-+*/%]\s*\d+)?\s*\)\)`)
	// parameter is &name=value of a query: a shell reads an assignment.
	parameter = regexp.MustCompile(`&([A-Za-z_]\w*)=`)
)

const (
	buildTerm = `!?(?:(?:github|env|vars|job|jobs|steps|runner|secrets|strategy|matrix|needs|inputs|parameters|variables)(?:\.[A-Za-z*][\w-]*|\['[\w-]+'\])+|` +
		`(?:hashFiles|format|contains|startsWith|endsWith|join|toJSON|fromJSON|success|always|failure|cancelled)\((?:'[^'{}$` + "`" + `]*'|[\w.*-]+|\s*,\s*)*\)|'[^'{}$` + "`" + `]*'|\d+)`
)

// expressionRest returns v without those expressions.
func expressionRest(v string) string {
	v = buildExpression.ReplaceAllString(v, "_")
	v = shortcode.ReplaceAllString(v, "_")
	return counter.ReplaceAllString(v, "_")
}

var (
	// aside is a word before words in brackets: "the file (in this example)". A
	// call has no two words side by side, but for the operators that are words.
	aside       = regexp.MustCompile(`([A-Za-z_]\w*[ \t]+)\(([ \t]*)([A-Za-z][\w.'’-]*)(,?[ \t]+)([A-Za-z][\w'’-]*)`)
	wordsBefore = set("new clone include include_once require require_once print echo not typeof void delete await async function fn static yield throw let var const return")
	wordsAfter  = set("and or xor instanceof in of as is")
)

// asideRest returns v without the bracket of an aside.
func asideRest(v string) string {
	return aside.ReplaceAllStringFunc(v, func(s string) string {
		m := aside.FindStringSubmatch(s)
		if wordsBefore[strings.ToLower(m[3])] || wordsAfter[strings.ToLower(m[5])] {
			return s
		}
		return m[1] + "_" + m[2] + m[3] + m[4] + m[5]
	})
}

// namedShell is the name of PowerShell with what stands behind it.
var namedShell = regexp.MustCompile("(?i)\\bpowershell(?:([`'\",.;:)!?]+)(?:$|\\s+([a-z]+)(?:$|[\\s,.]))|\\s+([a-z]+)[ ,.]+[a-z]+(?:$|[\\s,.])|\\s*$)")

// powershellRest returns v without the name of PowerShell in a sentence, where
// words follow it and not an option, a cmdlet or a program.
func powershellRest(v string) string {
	return replaceAt(namedShell, v, func(at int, m []string) bool {
		span := at > 0 && v[at-1] == '`' && strings.HasPrefix(m[1], "`") // the name alone, as code in a text
		return (span || !commandPlace(v, at)) && !isProgram(strings.ToLower(m[2])) && !isProgram(strings.ToLower(m[3]))
	})
}

// consoleLine is a call that writes to the log of a browser, on a line of its
// own below the first: a line of a listing.
var consoleLine = regexp.MustCompile(`(\n[ \t]*)(?:console\.(?:log|error|warn|info|debug)\(|import[ \t]+\{)`)

// listingRest returns v without the text the rules for JavaScript take for code.
func listingRest(v string) string { return consoleLine.ReplaceAllString(asideRest(v), "${1}_") }
