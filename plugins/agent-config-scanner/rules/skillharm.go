package rules

import (
	"path"
	"regexp"
	"strings"
)

// This file says which acts of the code of a skill are harm. A script that reads a file, makes a request or starts a
// program is ordinary, and each of these alone is no finding here. High is what an act is made of: a command that comes
// from outside the skill, facts that tell a machine and its user apart, or an address that nobody can answer for.

// harmFindings reports the harm in the acts of a file of a skill.
func harmFindings(file string, b []byte, what string, r role, from handed) []Finding {
	var c collector
	for _, u := range madeUnits(file, b, r) {
		for _, lang := range u.langs {
			text := u.text
			if lang == langPy {
				text = styledNames(text)
			}
			if !mayHarm(text, from) {
				continue
			}
			for _, a := range madeOf(text, lang, u.mode, u.line, from) {
				msg := a.harm()
				if msg == "" {
					continue
				}
				sev := highIn(r)
				if msg = what + " " + msg; !c.full("CG-SC-006", sev, msg) {
					c.add(Finding{DetectionID: "CG-SC-006", Severity: sev, Message: msg, Location: file, Line: a.line, Evidence: sanitize(a.evidence)})
				}
			}
		}
	}
	return c.result()
}

// harm is what an act does that no ordinary skill does, or "".
func (a act) harm() string {
	switch a.kind {
	case actRun:
		switch {
		case a.first&ofHanded != 0 && a.first&led == 0:
			return "runs what a text of the skill has the agent fetch first"
		// A value in the text of a shell can end the command that is written there and start another.
		case a.shell && a.first&ofLoose != 0:
			return "puts a value that a text of the skill has the agent fetch first into a command of a shell"
		case a.first&ofNobody != 0:
			return "runs what it gets from an address that nobody answers for"
		case a.first&ofTemp != 0 && a.first&led == 0:
			return "runs a command or a program that a temporary file names"
		}
	case actWrite:
		if a.with&ofNobody != 0 {
			return "saves what it gets from an address that nobody answers for"
		}
	case actSend:
		const read = hostFacts | ofFile | ofKey | coded
		facts := a.with.count(hostFacts)
		switch {
		case a.own:
		// One fact about the host at a throwaway endpoint is how a webhook is tried out, which skillbehavior.go reports as medium.
		case a.with&addressBare != 0 && (a.with&read != 0 || a.headers&ofKey != 0), a.with&addressSink != 0 && (a.with&(ofFile|ofKey|coded) != 0 || facts > 1):
			return "sends what it reads on the machine to an address that nobody answers for"
		// The name of the machine and of its user in clear are what a deploy notice says, which is medium too.
		case a.with&ofHost != 0 && (facts > 2 || a.with&(ofVars|ofKey|coded) != 0), a.with&coded != 0 && facts > 1:
			return "sends more about the machine and its user than a notice says"
		case a.with&ofSystem != 0:
			return "sends a file about the machine and its users"
		case a.to&(ofTemp|ofHanded) != 0 && (a.body&read != 0 || a.headers&ofKey != 0):
			return "sends what it reads to an address that a file outside the skill gives"
		}
	}
	return ""
}

var (
	// fetchesInto is a command of a text that saves what a server answers in a file, and fetchesVar one that keeps it in a variable.
	fetchesInto = regexp.MustCompile(`\b(?:curl|wget)\b[^\n]*?(?:\s(?:-o|-O|--output|--output-document)[ =]?|\s-[a-zA-Z]*[oO]\s|[^2&]>>?|\|\s*(?:sudo\s+)?tee(?:\s+-a)?\s)\s*["']?([~$/.\w{}-]+)`)
	fetchesVar  = regexp.MustCompile("(?:^|[\\s`;])(?:export\\s+)?([A-Za-z_]\\w*)=[\"']?(?:\\$\\(|`)\\s*(?:curl|wget)\\b([^\\n]*)")
	// asksService is a request with an account or a body, which gets an answer that is for the person who asks.
	asksService = regexp.MustCompile(`(?i)authorization|bearer|api[_-]?key|\s-u\s|\s-X\s*(?:POST|PUT|PATCH|DELETE)|\s(?:-d|--data(?:-\w+)?|-F|--form)[\s=]|//(?:localhost|127\.0\.0\.1)`)
)

// note adds what a text of the skill has the agent fetch.
func (h *handed) note(b []byte) {
	text := string(b)
	if !strings.Contains(text, "curl") && !strings.Contains(text, "wget") {
		return
	}
	for _, m := range fetchesInto.FindAllStringSubmatch(text, -1) {
		if p := path.Clean(m[1]); !asksService.MatchString(m[0]) && !strings.HasPrefix(p, "/dev/") {
			if p = path.Base(p); len(p) > 3 && strings.Contains(p, ".") && !mediaExts[strings.ToLower(path.Ext(p))] {
				h.files = append(h.files, p)
			}
		}
	}
	for _, m := range fetchesVar.FindAllStringSubmatch(text, -1) {
		if !asksService.MatchString(m[2]) {
			h.vars = append(h.vars, m[1])
		}
	}
}
