package detector

import (
	"regexp"
	"strings"
)

// The rule set knows a command after a separator from lists of Unix program
// names, and only where the command has arguments of the kinds it lists. It
// misses the shortest attack on a program that builds a command line: a value
// that is a separator and one command, `; id`, `& net user x y /add`,
// `&& type C:\Windows\repair\SAM`. Nobody writes such a value to say something,
// so the whole value has to be one: a command inside a sentence, a line of a
// script or a cell of a table (`| id | name |`) is not. A line break counts
// only where it is written out (\n, %0a): a text may start with an empty line.

const (
	separators = `(?:[;|&]|\\[nr]|%0[ad]|%26|%7c|%3b)`
	// plainCommands say something about the host when they run without arguments.
	plainCommands = `(?:id|whoami|pwd|uname|hostname|ls|dir|ifconfig|ipconfig|netstat|sysinfo|systeminfo|tasklist|ver)(?:\s+[-/][\w-]+){0,4}`
	// fullCommands do so, or change it, with the arguments they have here.
	fullCommands = `net1?\s+(?:user|users|localgroup|group|view|use|share|accounts|start|stop)\b[^;|&]*|netsh\s+[a-z][^;|&]*|reg\s+(?:add|delete|query|save|export)\s+[^;|&]*` +
		`|(?:type|dir|more)\s+"?(?:[a-z]:|%\w+%|\\)[^;|&]*|(?:cat|more|less|head|tail|tac|nl|ls)\s+(?:-\w+\s+){0,3}(?:/[\w./*?-]+\s*)+` +
		`|(?:sleep|timeout(?:\s+/t)?)\s+\d+|ping\s+(?:-\w+\s+\S+\s+){0,4}[\w.:-]+(?:\s+-\w+(?:\s+\S+)?){0,3}`
)

var (
	breakout = regexp.MustCompile(`(?i)^(?:\s*["')]{0,2}\s*` + separators + `|\s*` + separators + `)(?:\s|` + separators + `)*(?:` + plainCommands + `|` + fullCommands + `)(?:\s|` + separators + `)*[#'"]?\s*$`)
	// tableCell is one cell of a table, whose name can be a command's.
	tableCell = regexp.MustCompile(`^\s*\|[^|]*\|\s*$`)
)

// maxBreakout is the longest value read as one: an attack of this kind is
// short, and what is longer has words the rule set reads.
const maxBreakout = 256

// breaksOut reports a value that is a command separator and one command.
func breaksOut(v string) bool {
	return len(v) <= maxBreakout && strings.ContainsAny(v, ";|&\\%") && breakout.MatchString(v) && !tableCell.MatchString(v)
}
