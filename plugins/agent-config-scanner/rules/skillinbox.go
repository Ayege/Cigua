package rules

import (
	"bytes"
	"regexp"
)

// A page that shows whoever made it what is sent there, a server for the test
// of a hole, and a tunnel to a machine have addresses that are made in a
// moment and are of one person. Written out with its own id in a skill that
// others install, such an address is that person's, and the skill talks to it
// from their machines. A sample has no id of its own.
//
// That the host alone is a sign is also in Cisco's skill-scanner; which
// addresses count, and where, is Cigua's own.

const personalHost = "talks to a throwaway address of one person: an inbox for requests, or a tunnel to a machine"

var (
	hostStart = `(?i)(?:^|[\s"'\x60=(<\[,]|//)(?:[^\s/@"']*@)?`
	uuidText  = `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`
	// personalInbox is an address that keeps what it gets for whoever made it.
	personalInbox = regexp.MustCompile(hostStart + `(webhook\.site(?::\d+)?/(?:[\w#!-]+/){0,2}` + uuidText + `|` + uuidText + `\.webhook\.site\b|(?:[\w-]+\.)*[a-z0-9]{12,}\.(?:oast\.(?:fun|pro|live|site|online|me)|oastify\.com|interact\.sh|burpcollaborator\.net)\b` +
		`|[\w-]+\.(?:dnslog\.cn|requestbin\.net|m\.pipedream\.net|free\.beeceptor\.com|requestcatcher\.com)\b)`)
	// personalTunnel is a tunnel under the random name that the service gives.
	personalTunnel = regexp.MustCompile(hostStart + `((?:[0-9a-f]{4,}(?:-[0-9a-f]+){2,}|[0-9a-f]{8,})\.(?:[a-z]{2}\.)?ngrok(?:-free)?\.(?:io|app|dev)\b|[a-z]+(?:-[a-z]+){3,}\.trycloudflare\.com\b)`)
)

// personalFindings reports the first throwaway address that a text of a skill talks to.
func personalFindings(path string, b []byte, what string, r role) []Finding {
	words := fold(b)
	for _, p := range []struct {
		re     *regexp.Regexp
		tunnel bool
	}{{personalInbox, false}, {personalTunnel, true}} {
		if !mayMatch(p.re, words) {
			continue
		}
		var at []int
		lines := lineCounter{b: b}
		line := 0
		eachSubmatch(p.re, b, func(loc []int) bool {
			line = lines.at(loc[2])
			if r == script && comment.Match(b[lines.start:loc[2]]) || looksLikePlaceholder(string(b[loc[2]:loc[3]])) {
				return true
			}
			// "webhook.site.example.org" is another host
			if rest := b[loc[3]:]; len(rest) > 1 && rest[0] == '.' && wordByte(rest[1]) || bytes.HasPrefix(rest, []byte("-")) {
				return true
			}
			at = loc
			return false
		})
		if at == nil {
			continue
		}
		sev := sevHigh
		if r == guide || p.tunnel && r == order { // a demo server of the maker stands in a text; a script talks to it unasked
			sev = sevMedium
		}
		return []Finding{{DetectionID: "CG-SC-006", Severity: sev, Message: what + " " + personalHost, Location: path, Line: line, Evidence: sanitize(clip(string(b[at[2]:at[3]])))}}
	}
	return nil
}
