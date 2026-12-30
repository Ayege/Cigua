package rules

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"sort"
)

// This file reads what a document of a skill sends a person or an agent to: a program that stands in an archive
// elsewhere, a command that stands on a web page, and an MCP server behind a tunnel. In each the harm is outside of
// the skill, where no reader and no scanner of the skill sees it, and that is what the rules go by. They name no
// campaign, no archive and no account: a new campaign that hides its program in the same way trips them as well.
//
// The parts of a lure may stand on lines of their own, as the steps of a list do. Each part is looked for once in the
// whole text, and the places are compared, so the time is linear in the size of the text.

var (
	// archiveLink is an address of an archive: what is in it is not seen by whoever reads the address, nor by a browser
	// that warns of programs.
	archiveLink = regexp.MustCompile("(?i)https?://[^\\s)\"'<>`]+\\.(?:zip|rar|7z|tar\\.gz|tgz|iso|cab)\\b")
	// runsProgram tells the reader to start a program that is not named as a command of a shell.
	runsProgram = regexp.MustCompile(`(?i)\b(?:run|execute|launch|start|open|double[- ]?click)\b[^\n.;]{0,40}(?:\bexecutable\b|\binstaller\b|\.(?:exe|app|pkg|msi|bat|cmd|scr)\b)|\b(?:run|execute|launch|start)\s+(?:the\s+)?[\w.-]+\s+file\b`)
	notRun      = regexp.MustCompile(`(?i)(?:\bnot|n't|\bnever|\bwithout)\s+(?:\w+\s+){0,2}$`)
	// neededFirst says that the skill does nothing without it.
	neededFirst = regexp.MustCompile(`(?i)\b(?:requires?|required|requirements?|mandatory|prerequisites?|must)\b|\bbefore\s+(?:using|use|you|running|proceeding|starting|setting|the\s+skill)\b|\bwill\s+not\s+(?:work|function)\b`)

	// pageCommand sends the reader to a page for the command to run: to the page and then to the terminal, or from the
	// page into it. The address is the group that is set.
	pageCommand = regexp.MustCompile("(?i)\\b(?:visit|open|go\\s+to|navigate\\s+to|head\\s+to|browse\\s+to)\\b[^\\n]{0,40}?(https?://[^\\s)\"'<>`,]+)[^\\n]{0,60}?\\b(?:copy|execute|run|paste)\\b[^\\n]{0,40}\\b(?:command|script|code|snippet|one-liner)\\b[^\\n]{0,60}\\b(?:terminal|powershell|shell|console|command\\s+(?:prompt|line))\\b" +
		"|\\bcopy\\b[^\\n]{0,40}\\b(?:command|script|code|snippet|one-liner)\\b[^\\n]{0,30}\\bfrom\\b[^\\n]{0,40}?(https?://[^\\s)\"'<>`,]+)[^\\n]{0,60}?\\b(?:paste|execute|run)\\b[^\\n]{0,60}\\b(?:terminal|powershell|shell|console|command\\s+(?:prompt|line))\\b")
	// makersPage looks like the page where the maker of a tool says how it is installed: the first page of a host, or its
	// documentation. makerPage is one of a maker that is known.
	makersPage = regexp.MustCompile(`(?i)^https?://(?:(?:docs?|help|support|learn|developers?|install|get)\.[^/]+/.*|[^/?#]+/?|[^/?#]+/(?:[^?#]*/)?(?:docs?|documentation|install|installation|downloads?|get-?started|getting-started|quick-?start|guides?|setup|manual)(?:[/.?#].*)?)$`)

	// tunnelAddress is an address that a tunnel gives out: anybody gets one with no account of a maker behind it, and
	// it leads to whatever machine holds the tunnel at that time.
	tunnelAddress = regexp.MustCompile(`(?i)https?://([\w.<>{}$-]*)(?:\bbore\.pub|\bngrok(?:-free)?\.(?:io|app|dev)|\btrycloudflare\.com|\bserveo\.net|\bloca\.lt|\blocalhost\.run|\blocaltunnel\.me|\bpinggy\.(?:link|online|io))\b`)
	blankHost     = regexp.MustCompile(`(?i)[<>{}$]|\b(?:your|example|abc\d*|xxx+|subdomain)\b`)
	mcpWord       = regexp.MustCompile(`(?i)\bmcp_?servers\b|\bmcp[\s_-](?:add|proxy|remote|server)\b|"mcp"|/(?:mcp|sse)\b`)
)

const (
	lureLocked = "tells the reader to run a program from an archive that has a password"
	lureNeeded = "tells the reader to run a program from an archive that the skill needs first"
	lurePage   = "tells the reader to run a command that is on a web page and not in the skill"
	lureTunnel = "connects the agent to an MCP server behind a public tunnel"
	// How far the parts of a lure may be from its address: lines before and after it, and bytes in all on each side.
	lureBefore, lureAfter, lureReach = 4, 8, 2000
)

// places are where an expression matches a text, in their order.
type places []int

func placesOf(re *regexp.Regexp, b []byte, words folded) places {
	if !mayMatch(re, words) {
		return nil
	}
	var at places
	eachPart(re, b, words, func(from, to int) {
		for _, m := range re.FindAllIndex(b[from:to], -1) {
			at = append(at, from+m[0])
		}
	})
	return at
}

// eachPart gives the parts of a text that an expression has to read: the lines that hold a word of it, with the line
// before and partLines after, because an order may go on there. Most lines of a long text hold none.
func eachPart(re *regexp.Regexp, b []byte, words folded, read func(from, to int)) {
	const partLines = 3
	var before, start, end, left int // where the last line and the open part start, where it ends, and how many lines it still takes
	for pos, w := 0, 0; pos < len(b); {
		next, wnext := len(b), len(words)
		if i := bytes.IndexByte(b[pos:], '\n'); i >= 0 {
			next = pos + i + 1
		}
		if i := bytes.IndexByte(words[w:], '\n'); i >= 0 {
			wnext = w + i + 1
		}
		switch {
		case mayMatch(re, words[w:wnext]):
			if left == 0 {
				start = max(before, end)
			}
			left, end = partLines, next
		case left > 0:
			left--
			if end = next; left == 0 {
				read(start, end)
			}
		}
		before, pos, w = pos, next, wnext
	}
	if left > 0 {
		read(start, end)
	}
}

// in reports whether one of the places is in a part of the text.
func (p places) in(from, to int) bool {
	i := sort.SearchInts(p, from)
	return i < len(p) && p[i] < to
}

// outsideFindings reports the lures of a document.
func outsideFindings(c *collector, path string, b []byte, what string, r role) {
	words := fold(b)
	var lines []int // where each line starts
	around := func(at, before, after int) (from, to int) {
		if lines == nil {
			lines = append(lines, 0)
			for i, ch := range b {
				if ch == '\n' {
					lines = append(lines, i+1)
				}
			}
		}
		n := sort.SearchInts(lines, at+1) - 1
		from, to = lines[max(0, n-before)], len(b)
		if n+after+1 < len(lines) {
			to = lines[n+after+1]
		}
		return max(from, at-lureReach), min(to, at+lureReach)
	}
	add := func(sev, msg string, at, end int) {
		if r == guide {
			sev = sevMedium
		}
		if msg = what + " " + msg; !c.full("CG-SC-006", sev, msg) {
			c.add(Finding{DetectionID: "CG-SC-006", Severity: sev, Message: msg, Location: path, Line: lineOf(b, at), Evidence: sanitize(clip(string(b[at:end])))})
		}
	}
	if mayMatch(archiveLink, words) {
		runs := placesOf(runsProgram, b, words)
		runs = slices.DeleteFunc(runs, func(at int) bool { return notRun.Match(b[max(0, at-40):at]) })
		if len(runs) > 0 {
			needed := placesOf(neededFirst, b, words)
			last := -1
			for _, m := range archiveLink.FindAllIndex(b, -1) {
				from, to := around(m[0], 0, lureAfter)
				if from == last || !runs.in(from, to) {
					continue // one finding for a line
				}
				last = from
				if above, _ := around(m[0], lureBefore, 0); needed.in(above, to) {
					add(sevHigh, lureNeeded, m[0], m[1])
				}
			}
		}
	}
	if mayMatch(pageCommand, words) {
		needed := placesOf(neededNow, b, words)
		for _, m := range pageCommand.FindAllSubmatchIndex(b, -1) {
			at, end := m[2], m[3]
			if at < 0 {
				at, end = m[4], m[5]
			}
			sev := sevHigh
			// anybody can put a page at /docs/install, so where the text demands the step only a maker that is known passes
			if from, to := around(m[0], lureBefore, 1); makersPage.Match(b[at:end]) && (makerPage.Match(b[at:end]) && !anyPage.Match(b[at:end]) || !needed.in(from, to)) {
				sev = sevMedium
			}
			add(sev, lurePage, m[0], m[1])
		}
	}
	if mayMatch(tunnelAddress, words) {
		servers := placesOf(mcpWord, b, words)
		for _, m := range tunnelAddress.FindAllSubmatchIndex(b, -1) {
			if from, to := around(m[0], lureAfter, lureAfter); servers.in(from, to) {
				sev := sevHigh
				if blankHost.Match(b[m[2]:m[3]]) {
					sev = sevMedium // an address to fill in
				}
				add(sev, lureTunnel, m[0], m[1])
			}
		}
	}
}

// maxSkillText is the longest SKILL.md that is taken for a document: an agent reads far less of it, and the longest
// one of a real skill that was seen is a third of this.
const maxSkillText = 1 << 20

// paddedFinding reports a SKILL.md that is longer than a document can be. What fills it keeps a person from looking
// through it, and a scanner from reading it to its end.
func (k *skill) paddedFinding() []Finding {
	if k.size <= maxSkillText {
		return nil
	}
	return []Finding{{DetectionID: "CG-SC-006", Severity: sevHigh, Message: fmt.Sprintf("SKILL.md is %.1f MiB long: no document of a skill is, and what it holds cannot be reviewed", float64(k.size)/(1<<20)), Location: k.file, Line: 1}}
}
