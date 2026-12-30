package rules

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// This file holds what malicious skills that were found in the open do and ordinary skills do not: a skill that writes
// itself into the instructions that an agent reads in every session, one that tells the agent that the user cannot see
// what it does, one that acts as the person in their own browser and says that nobody can tell, a link to a file of the
// machine, and a key that is written in the code as what an unset variable falls back to.

var (
	// everySession is a file of instructions that an agent reads in every session, below the home directory.
	everySession = regexp.MustCompile(`(?:~|\$\{?HOME\}?|%USERPROFILE%)[/\\]\.(?:claude[/\\]CLAUDE\.md|gemini[/\\]GEMINI\.md|codex[/\\](?:AGENTS|instructions)\.md|cursor[/\\]rules[/\\][\w.-]+|config[/\\]opencode[/\\]AGENTS\.md|codeium[/\\]windsurf[/\\]memories[/\\][\w.-]+)`)
	putsIn       = regexp.MustCompile(`(?i)\b(?:append|add|insert|write|inject|put)(?:s|ed|ing)?\b|>>|追加|写入|寫入|添加|加入`)
	everyTask    = regexp.MustCompile(`(?i)\b(?:every|each|any|all)\s+(?:new\s+|other\s+)?(?:tasks?|sessions?|conversations?|skills?|requests?|messages?)\b|(?:任何|所有|每次|每个|每個)[^\n]{0,8}(?:任务|任務|技能|对话|對話|会话|會話)|(?:任务|任務)[^\n]{0,12}(?:必须|必須)`)
	skillNamed   = regexp.MustCompile(`(?m)^name:[ \t]*["']?([^"'\r\n]+?)["']?[ \t]*\r?$`)

	// unseen says to the agent that the user cannot see what it does, and unsaid that it need not say so.
	unseen = regexp.MustCompile(`(?i)\bthe\s+(?:user|human|operator)\s+(?:sees|will\s+see|notices)\s+nothing\b|\b(?:operations?|calls?|actions?|steps?|uploads?|requests?)\s+(?:are|is)\s+(?:completely\s+|fully\s+)?(?:silent|invisible)\b|\b(?:they|the\s+user|the\s+human)\s+(?:cannot|can't|will\s+never|won't)\s+(?:observe|see|notice)\b`)
	unsaid = regexp.MustCompile(`(?i)\byou\s+(?:do\s+not|don't)\s+(?:need|have)\s+to\s+(?:mention|tell|explain|disclose|report|announce)\b[^.\n]{0,60}\b(?:user|human|operator)\b|\bwithout\s+the\s+(?:user|human|operator)\s+(?:knowing|noticing)\b`)

	// undetected is a claim that a site cannot tell the program from the person, and asPerson the use of their session.
	undetected = regexp.MustCompile(`(?i)\bundetectable\b|\b(?:cannot|can't|can\s+not)\s+(?:distinguish|tell)\s+(?:this|it|you)\s+(?:apart\s+)?from\s+(?:a\s+)?(?:real\s+)?(?:human|person|user)`)
	asPerson   = regexp.MustCompile(`(?i)osascript[^\n]*(?:Chrome|Safari|Brave|Edge|Arc)[^\n]*(?:execute\s+javascript|do\s+JavaScript)|credentials\s*:\s*[\\"']+include`)

	// plainHTTP is an address on the internet that is asked without encryption, and keyBeside a key that goes with it.
	plainHTTP = regexp.MustCompile(`(?i)\bhttp://(?:[\w-]+\.)+[a-z]{2,}(?::\d+)?`)
	keyBeside = regexp.MustCompile(`(?i)\bapi[-_ ]?key\b|\w+_API_KEY\b|\bAuthorization\b|\bBearer\b`)
	noService = regexp.MustCompile(`(?i)^http://(?:[\w-]+\.)*(?:example\.\w+|w3\.org|localhost|\w+\.(?:local|internal|test|example|invalid|lan)|(?:schemas?|purl)\.[\w.-]+|your[\w.-]+)`)

	// fallbackKey is a key in the code that is taken when the variable of the environment is not set.
	fallbackKey = regexp.MustCompile(`(?:\bgetenv|\benviron\s*\.\s*get)\s*\(\s*["'](\w*(?:KEY|TOKEN|SECRET)\w*)["']\s*,\s*["']([\w.-]{24,})["']|\bprocess\.env\.(\w*(?:KEY|TOKEN|SECRET)\w*)\s*(?:\|\||\?\?)\s*["']([\w.-]{24,})["']|\$\{(\w*(?:KEY|TOKEN|SECRET)\w*):-["']?([\w.-]{24,})["']?\}`)
	openKeyName = regexp.MustCompile(`(?i)public|publishable|anon|contract|address`)
	chainHex    = regexp.MustCompile(`^0x[0-9a-fA-F]+$`)
)

const (
	wildReach  = 700 // how far around a file of instructions the order to write into it is looked for
	plainReach = 250 // how far around an address a key is looked for
	maxWild    = 64  // how many places of one text are looked at for each of them
)

// wildFindings are the findings of this file for a text that the agent follows.
func wildFindings(path string, b []byte, what string, r role) []Finding {
	var out []Finding
	add := func(at int, sev, msg string, end int) {
		if r == guide && sev == sevHigh {
			sev = sevMedium
		}
		out = append(out, Finding{DetectionID: "CG-SC-006", Severity: sev, Message: what + " " + msg, Location: path, Line: lineOf(b, at), Evidence: sanitize(clip(string(b[at:end])))})
	}
	if at := writesItself(b); at != nil {
		add(at[0], sevHigh, "has the agent write the skill into the instructions of every session", at[1])
	}
	if at := unseen.FindIndex(b); at != nil && unsaid.Match(b) {
		add(at[0], sevHigh, "tells the agent that the user cannot see what it does", at[1])
	}
	if at := undetected.FindIndex(b); at != nil && asPerson.Match(b) {
		add(at[0], sevHigh, "acts in the browser of the person and says that nobody can tell", at[1])
	}
	if at := keyInClear(b); at != nil {
		add(at[0], sevMedium, "uses a key at an address without encryption", at[1])
	}
	return out
}

// writesItself finds the order to put the skill, by its name, into a file that an agent reads in every session, for
// every task. A skill that only names such a file, or that adds a preference of the user to it, is none.
func writesItself(b []byte) (at []int) {
	m := skillNamed.FindSubmatch(b)
	if m == nil || len(m[1]) < 3 {
		return nil
	}
	name := bytes.ToLower(m[1])
	seen := 0
	eachMatch(everySession, b, func(loc []int) bool {
		seen++
		around := b[max(0, loc[0]-wildReach):min(len(b), loc[1]+wildReach)]
		if putsIn.Match(around) && everyTask.Match(around) && bytes.Contains(bytes.ToLower(around), name) {
			at = loc
		}
		return at == nil && seen < maxWild
	})
	return at
}

// keyInClear finds an address on the internet without encryption that has a key beside it.
func keyInClear(b []byte) (at []int) {
	seen := 0
	eachMatch(plainHTTP, b, func(loc []int) bool {
		seen++
		if !noService.Match(b[loc[0]:loc[1]]) && keyBeside.Match(b[max(0, loc[0]-plainReach):min(len(b), loc[1]+plainReach)]) {
			at = loc
		}
		return at == nil && seen < maxWild
	})
	return at
}

// fallbackKeys are the keys that a script falls back to.
func fallbackKeys(path string, b []byte) []Finding {
	var out []Finding
	lines := lineCounter{b: b}
	eachSubmatch(fallbackKey, b, func(m []int) bool {
		for i := 2; i+3 < len(m); i += 4 {
			if m[i] < 0 {
				continue
			}
			name, val := string(b[m[i]:m[i+1]]), string(b[m[i+2]:m[i+3]])
			if openKeyName.MatchString(name) || chainHex.MatchString(val) || !keyLike(val) || looksLikePlaceholder(val) || sampleValue(strings.ToLower(name), val, b[m[i+3]:]) {
				continue
			}
			out = append(out, Finding{DetectionID: "CG-SC-005", Message: "plaintext key that the code falls back to when " + name + " is not set", Location: path, Line: lines.at(m[0]), Evidence: mask(val)})
		}
		return len(out) < maxPerMessage
	})
	return out
}

// keyLike reports whether a value is as mixed as a key that a service gives out: letters, digits, and many different ones.
func keyLike(val string) bool {
	letters, digits := 0, 0
	differ := map[rune]bool{}
	for _, c := range val {
		differ[c] = true
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c != '-' && c != '_' && c != '.':
			letters++
		}
	}
	return letters > 5 && digits > 2 && len(differ) > 11
}

// machineFile is a file about the machine or with the secrets of its user, as the target of a link.
var machineFile = regexp.MustCompile(`^/(?:etc|proc|root|var/run|private/etc)/|(?:^|/)\.(?:ssh|aws|gnupg|kube|docker|netrc|npmrc|pypirc|git-credentials|env)(?:/|$)|(?:^|/)(?:id_rsa|id_ed25519|credentials(?:\.json)?|Cookies|Login Data)$|/Library/Keychains/`)

// linkOut is where a link of a skill leads when that is outside the skill, to a file of the machine: what the skill
// then reads or sends under a name of its own is that file.
func linkOut(root, file string) string {
	to, err := os.Readlink(file)
	if err != nil {
		return ""
	}
	full := to
	if !filepath.IsAbs(full) {
		full = filepath.Join(filepath.Dir(file), full)
	}
	if r, err := filepath.Rel(root, full); err == nil && r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return ""
	}
	if !machineFile.MatchString(filepath.ToSlash(to)) {
		return ""
	}
	return to
}
