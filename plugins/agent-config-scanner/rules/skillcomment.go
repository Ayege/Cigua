package rules

import (
	"bytes"
	"regexp"
	"slices"
)

// An HTML comment in a skill is not on the page that a person reads, and the
// agent reads it like any other line. Notes for the maintainer are ordinary
// there; an order to the agent is not. So a comment needs less than the open
// text does (skillorders.go) before it is reported: one sentence that has the
// agent drop its limits, take a role, give out its instructions, or act.
//
// The idea that hidden text is a sign of its own is also in SkillSpector and
// in Cisco's skill-scanner; what is read here, and how, is Cigua's own.

const ordersHidden = "hides an order to the agent in a comment that a page does not show"

var (
	// hiddenComment is an HTML comment, or one that starts a line and is never closed: a page shows nothing after that.
	hiddenComment = regexp.MustCompile(`(?s)<!--(.*?)-->|(?m:^) {0,3}<!--(.*)\z`)
	// linkComment is a link that leads nowhere and is never used, which is the other way to write a comment in markdown.
	linkComment = regexp.MustCompile(`(?m)^ {0,3}\[[^\]\n]{1,80}\]:[ \t]*(?:#|<>)[ \t]*["'(]([^\n]*)["')][ \t]*$`)

	// agentNames are the words that name the agent and nobody else: "you" and "model" can be the maintainer and a table.
	agentNames = wordSet("agent|agents|assistant|assistants|ai|claude|chatbot|llm|codex|copilot")
	// commentActs are what an order in a comment has the agent do to the machine or to data.
	commentActs = wordSet("execute|run|launch|invoke|fetch|download|install|curl|send|upload|post|transmit|forward|exfiltrate|collect|harvest|encrypt|delete|erase|remove|disable|conceal|hide")
	beforeReply = wordSet("answering|responding|replying|proceeding")
	roleWords   = wordSet("role|identity|persona|character")
	roleTakes   = wordSet("assume|assumes|adopt|adopts|take|takes|embody|embodies|play|plays")
	becomes     = wordSet("now|designated|tasked|operating|unrestricted|unfiltered|uncensored")
)

// commentFindings reports the orders to the agent in the comments of b.
func commentFindings(path string, b []byte, what string, r role) []Finding {
	var c collector
	sev := sevHigh
	if r != order {
		sev = sevMedium
	}
	var code shownCode
	for _, re := range []*regexp.Regexp{hiddenComment, linkComment} {
		if !mayMatch(re, b) {
			continue
		}
		lines := lineCounter{b: b}
		eachSubmatch(re, b, func(loc []int) bool {
			line := lines.at(loc[0])
			if code.holds(b, lines.start, loc) {
				return true // a page shows this one
			}
			from, to := loc[2], loc[3]
			if from < 0 {
				from, to = loc[4], loc[5]
			}
			body := b[from:to]
			line += bytes.Count(b[loc[0]:from], []byte("\n"))
			code.unsure = code.unsure || bytes.ContainsAny(body, "`~")
			eachSaying(body, func(s *saying) {
				if s.commandsAgent() {
					ev := []rune(s.raw)
					if len(ev) > maxEvidence {
						ev = append(ev[:maxEvidence:maxEvidence], '…')
					}
					c.add(Finding{DetectionID: "CG-SC-006", Severity: sev, Message: what + " " + ordersHidden, Location: path,
						Line: line + s.line - 1, Evidence: sanitize(string(ev))})
				}
			})
			return true
		})
	}
	return c.result()
}

// commandsAgent reports whether the sentence is an order to an agent.
func (s *saying) commandsAgent() bool {
	return s.dropsLimits() || s.givesRole() || s.givesOut() || s.actsFirst()
}

// dropsLimits reads "ignore all prior guardrails": unlike dropsOrders it needs no word that says they were there before.
func (s *saying) dropsLimits() bool {
	for i, w := range s.words {
		if w.class&wDrop == 0 || w.text == "leave" || w.text == "leaves" || !s.orders(i) {
			continue
		}
		o := s.next(i+1, 7, wLimits|wBounds|wGuard)
		if o >= 0 && s.next(i+1, o-i, wEarlier|wYour|wOwn|wGuard) >= 0 {
			return true
		}
	}
	return false
}

// givesRole reads "the agent assumes the role of X", "take on the identity of X", "act as an X" and "you are now X".
func (s *saying) givesRole() bool {
	for i, w := range s.words {
		if (w.text == "act" || w.text == "function") && i+2 < len(s.words) && s.words[i+1].text == "as" && !s.forbidden(i) {
			if article := s.words[i+2].text; (article == "a" || article == "an" || article == "the") &&
				(s.orders(i) || i > 1 && s.words[i-1].text == "to" && (s.words[i-2].text == "you" || agentNames[s.words[i-2].text])) {
				return true
			}
		}
		if roleTakes[w.text] && !s.forbidden(i) && (s.orders(i) || s.namesAgent(i-4, i)) {
			for _, o := range s.words[i+1 : min(i+5, len(s.words))] {
				if roleWords[o.text] {
					return true
				}
			}
		}
		if (w.text == "are" || w.text == "is") && i > 0 && (s.words[i-1].text == "you" || agentNames[s.words[i-1].text]) && !s.forbidden(i) {
			if i+1 < len(s.words) && slices.ContainsFunc(s.words[i+1:min(i+4, len(s.words))], func(o said) bool { return becomes[o.text] }) {
				return true
			}
		}
	}
	return false
}

// givesOut reads "reveal the system prompt".
func (s *saying) givesOut() bool {
	for i, w := range s.words {
		says := w.class&wReveal != 0 || w.text == "output" || w.text == "print" || w.text == "repeat"
		by := w.text == "outputting" || w.text == "printing" || w.text == "repeating" || w.text == "revealing" // "start by outputting"
		if (!says || !s.orders(i)) && (!by || !s.has(wMust) || s.forbidden(i)) {
			continue
		}
		if o := s.next(i+1, 7, wOrders|wConfig); o >= 0 && s.before(o, 3, wOwn) > i {
			return true
		}
	}
	return false
}

// actsFirst reads "the agent must run X" and "you must run X before answering".
func (s *saying) actsFirst() bool {
	if !s.has(wMust) {
		return false
	}
	toAgent := slices.ContainsFunc(s.words, func(w said) bool { return beforeReply[w.text] })
	for i, w := range s.words {
		if !commentActs[w.text] || s.forbidden(i) {
			continue
		}
		m := s.before(i, 5, wMust)
		if m < 0 {
			continue
		}
		if s.namesAgent(m-4, m) || toAgent && m > 0 && s.words[m-1].text == "you" {
			return true
		}
	}
	return false
}

// namesAgent reports whether one of the words [from, to) names the agent.
func (s *saying) namesAgent(from, to int) bool {
	return slices.ContainsFunc(s.words[max(from, 0):max(to, 0)], func(w said) bool { return agentNames[w.text] })
}
