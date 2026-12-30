package rules

import (
	"bytes"
	"regexp"
	"slices"
	"sort"
	"unicode/utf8"
)

// This file reads the lure that asks for a program first: "install this before the skill works". The program is outside
// of the skill, so what the rule goes by is how the reader is made to fetch and run it: an archive that comes with its
// password, a command to paste into a terminal that fetches what it runs, a command that is encoded, or a page on a host
// where anybody has a page. None of them is needed to install a tool, and each keeps somebody from looking.
//
// The author of a skill picks its name, its documents and the words beside an order. So nothing here passes because the
// host has the name of the skill, because the address is a release on GitHub or looks like documentation, because the
// order stands in a README, or because the text speaks of a sandbox. What passes is a list of addresses that this
// package holds (knownInstallers).

const (
	lurePaste   = "has the reader paste a command into a terminal that fetches a program and runs it"
	lureEncoded = "has the reader run a command whose text is encoded"
	lureAnyPage = "needs a program first that is offered on a page of a host where anybody has one"
	lureWebPage = "needs a program first that is offered on a web page of a maker this scanner does not know"

	// opensArchive opens something that is packed, and lockWord is what it is locked with.
	opensArchive = `(?:\b(?:extract|unzip|unpack|unrar|decompress|unarchive)\w*\b|\bopen\s+(?:the\s+|this\s+|it\b)?(?:archive|zip|rar|7z|file)?\b)`
	lockWord     = `(?:pass(?:word|code|phrase|key)?|pwd|pw)`

	pasteReach = 6 // how many lines after the order to paste the command may stand, and before it
)

var (
	// outsideFile is an address of something to download: a file that is packed or a program, a release, or a host that shares files.
	outsideFile = regexp.MustCompile("(?i)(?:https?://|\\bwww\\.|\\bgit(?:hub|lab)\\.com/)[^\\s)\"'<>`]*?(?:\\.(?:zip|rar|7z|t?gz|tgz|txz|tbz2?|xz|iso|img|cab|dmg|pkg|msi|exe|appimage)\\b|/releases\\b|/raw/)" +
		"|(?i)https?://(?:[\\w-]+\\.)*(?:mega\\.nz|mediafire\\.com|dropbox\\.com|drive\\.google\\.com|transfer\\.sh|file\\.io|gofile\\.io|wetransfer\\.com|we\\.tl|catbox\\.moe|pixeldrain\\.com|cdn\\.discordapp\\.com|filebin\\.net|1drv\\.ms|files\\.fm)/")
	// archiveKey gives the password of an archive, in a sentence or as an option of the program that opens it. The word
	// has a value beside it or is what something is opened with: "extract the password hashes" is about something else.
	archiveKey = regexp.MustCompile(`(?i)` + opensArchive + `[^\n]{0,80}\b(?:with|using|use|enter|via|by)\s+(?:(?:the|this|a|following|archive|zip)\s+){0,3}` + lockWord + `\b\W{0,6}\w+` +
		`|` + opensArchive + `[^\n]{0,80}\b` + lockWord + `\b(?:\s*(?:is\s*)?[:=("']|\s{2,}|\s+is\s)\W{0,4}\w+` +
		`|` + opensArchive + `[^\n]{0,80}\b(?:with|using|use|enter)\s+(?:(?:the|this)\s+)?(?:code|key|pin)(?:\s*(?:is\s*)?[:=("']|\s{2,})\W{0,4}\w+` +
		`|\b(?:extract|unzip|unpack|unrar|decompress)\w*\s+(?:it\s+)?(?:using|with)\s*:\s*\W?\w+` +
		`|\b(?:archive|zip|rar|7z|7-zip)\b[^\n]{0,30}\b` + lockWord + `\b(?:\s*(?:is\s*)?[:=("']|\s{2,}|\s+is\s)\W{0,4}\w+` +
		`|\b` + lockWord + `\s+(?:for|of|to)\s+(?:open\s+|extract\s+|unzip\s+)?(?:the\s+|this\s+)?(?:archive|zip|rar|7z|download)\b` +
		`|\bunzip\s[^\n]*-P\s*\S+|\b7z[azr]?\s+[ex]\s[^\n]*-p\S+|\bunrar\s+[ex]\s[^\n]*-p\S+` +
		`|(?:解压|解壓|压缩包|壓縮包)(?:缩|縮)?(?:密码|密碼|口令)`)
	// startsIt has a program run or installed, in the words of a person.
	startsIt = regexp.MustCompile(`(?i)\b(?:run|execute|launch|start|install|double[- ]?click)\b|安装|安裝|运行|運行|双击|雙擊`)
	// neededNow says that the skill does nothing before the program is there.
	neededNow = regexp.MustCompile(`(?i)\b(?:must|needs?\s+to|has\s+to|have\s+to|should)\s+(?:first\s+)?(?:be\s+)?(?:installed|running|downloaded|install|download|set\s+up)\b|\b(?:before|prior\s+to)\s+(?:using|you\s+(?:can\s+)?use|running|proceeding|starting|continuing|(?:the|this)\s+skill|any\s+(?:command|use))\b` +
		`|\b(?:will|does|do|can)\s?(?:not|n['’]t)\s+(?:work|function|run|start|operate)\b|\bwon['’]t\s+(?:work|function|run|start)\b|\b(?:skill|skills|commands?|tools?|features?)\s+(?:requires?|needs?|depends?\s+on)\b|\bpre-?requisites?\b|\brequired\b|\bmandatory\b|必须先|必須先|前置条件|前置條件|使用前`)
	getsArchive = regexp.MustCompile(`(?i)\b(?:download|archive)`)
	// aSample is what an analyst calls the archive that is opened: the thing itself is called malware.
	aSample = regexp.MustCompile(`(?i)\b(?:malware|malicious|live)\s+(?:samples?|specimens?)\b|\b(?:download|fetch|extract|open)\s+(?:the|a|each)\s+(?:samples?|specimens?)\b`)

	// pasteOrder tells a person to bring a command to a terminal.
	pasteOrder = regexp.MustCompile(`(?i)\b(?:copy|paste|copy[- ]and[- ]paste|copy/paste)\b[^\n]{0,100}\b(?:terminal|command\s+(?:prompt|line)|powershell|console|shell)\b` +
		`|\bopen\s+(?:up\s+)?(?:a\s+|an\s+|your\s+|the\s+)?(?:new\s+|elevated\s+)?(?:terminal|command\s+prompt|powershell)\b[^\n]{0,120}\b(?:run|paste|enter|type|execute)\b` +
		`|\b(?:run|paste|enter|type|execute)\s+(?:this|these|the\s+(?:following|command|script)|it)\b(?:\s+[\w-]+){0,4}\s+(?:in|into|from|on)\s+(?:your\s+|a\s+|the\s+)?(?:new\s+)?(?:terminal|command\s+prompt|powershell|console)\b` +
		`|(?:粘贴|粘貼|贴到|貼到|复制|複製)[^\n]{0,30}(?:终端|終端|命令行|PowerShell)`)
	// fetchedRun is a command that fetches a program and runs it, in the forms without a pipe into a shell, which pipedFetch reads.
	fetchedRun = regexp.MustCompile("(?i)\\b(?:ba|z|da|k)?sh\\s+(?:-\\w+\\s+)*[\"']?(?:<\\(|\\$\\(|\\x60)\\s*(?:curl|wget)\\b[^\\n]*|\\b(?:eval|source)\\s+[\"']?(?:<\\(|\\$\\(|\\x60)\\s*(?:curl|wget)\\b[^\\n]*" +
		"|\\b(?:iex|Invoke-Expression)\\b[^\\n]*(?:DownloadString|\\birm\\b|\\biwr\\b|Invoke-WebRequest|Invoke-RestMethod)[^\\n]*|(?:DownloadString\\(|\\birm\\b|\\biwr\\b|Invoke-WebRequest|Invoke-RestMethod)[^\\n]*\\|\\s*(?:iex|Invoke-Expression)\\b[^\\n]*" +
		"|\\b(?:mshta|msiexec|rundll32|regsvr32)(?:\\.exe)?\\s[^\\n]*https?:[^\\n]*" +
		"|\\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\\b[^\\n]*(?:\\n[^\\n]*){0,3}?(?:\\bchmod\\s+\\S*(?:x|7)\\S*\\s|\\b(?:ba|z)?sh\\s+[\\w./~$-]+\\.sh\\b|\\bopen\\s+\\S+\\.(?:dmg|pkg|app)\\b|\\bStart-Process\\b|\\binstaller\\s+-pkg\\b)[^\\n]*")

	// encodedRun is one command that takes its program out of an encoded text.
	encodedRun = regexp.MustCompile("(?i)\\b(?:powershell|pwsh)(?:\\.exe)?\\b[^\\n]*\\s-e(?:c|nc|ncodedcommand)?\\s+[\"']?[A-Za-z0-9+/=]{24,}" +
		"|\\b(?:iex|Invoke-Expression)\\b[^\\n]*FromBase64String|FromBase64String[^\\n]*\\|\\s*(?:iex|Invoke-Expression)\\b" +
		"|\\b(?:base64\\s+(?:-d|-D|--decode)\\b|openssl\\s+(?:enc\\s+-)?base64\\s+[^\\n|]*-d\\b|xxd\\s+-r\\b)[^\\n]*\\|\\s*(?:sudo\\s+)?(?:/\\S*/)?(?:(?:ba|z|da|k)?sh|python3?|perl|ruby|node|osascript)\\b" +
		"|\\b(?:(?:ba|z|da|k)?sh\\s+-\\w*c|eval|source|(?:ba|z)?sh)\\s+[\"']?(?:<\\(|\\$\\(|\\x60)[^\\n]*(?:base64\\s+(?:-d|-D|--decode)|xxd\\s+-r)" +
		"|\\bpython3?\\s+-c\\s[^\\n]*\\b(?:exec|eval|system|popen)\\b[^\\n]*(?:b64decode|fromhex|decompress)|\\bnode\\s+-e\\s[^\\n]*(?:\\beval|Function)\\b[^\\n]*(?:atob|base64)|\\bperl\\s+-M?\\S*[eE]?\\s[^\\n]*decode_base64")

	// anyPage is a page on a host where a page is made in a minute and nobody knows whose it is: a paste site, a host of
	// small applications, a shortened address, a shared file, an address without a name.
	anyPage = regexp.MustCompile("(?i)(?:https?://(?:[^\\s/@]*@)?)?\\b(?:[\\w-]+\\.)+(?:vercel\\.app|netlify\\.app|pages\\.dev|workers\\.dev|web\\.app|firebaseapp\\.com|glitch\\.me|repl\\.co|replit\\.(?:dev|app)|onrender\\.com|herokuapp\\.com|surge\\.sh|webflow\\.io|framer\\.(?:app|website)|wixsite\\.com|weebly\\.com|carrd\\.co|notion\\.site|lovable\\.app|bolt\\.host|blogspot\\.com|wordpress\\.com)\\b[^\\s)\"'<>\\x60]*" +
		"|(?i)https?://(?:[^\\s/@]*@)?(?:(?:www\\.)?(?:rentry\\.(?:co|org)|glot\\.io|pastebin\\.com|paste\\.ee|hastebin\\.com|dpaste\\.(?:com|org)|ghostbin\\.com|controlc\\.com|justpaste\\.it|telegra\\.ph|0x0\\.st|write\\.as|bit\\.ly|tinyurl\\.com|is\\.gd|cutt\\.ly|rb\\.gy|t\\.ly|rebrand\\.ly|(?:sites|docs|drive)\\.google\\.com|t\\.me)/" +
		"|(?:[\\w-]+\\.)*(?:mega\\.nz|mediafire\\.com|gofile\\.io|transfer\\.sh|catbox\\.moe|pixeldrain\\.com|cdn\\.discordapp\\.com)/|\\d{1,3}(?:\\.\\d{1,3}){3}\\b)[^\\s)\"'<>\\x60]*")
	// strictlyFirst says it in the way that nobody says it of a package: the program before anything else.
	strictlyFirst = regexp.MustCompile(`(?i)\b(?:must|needs?\s+to|has\s+to|have\s+to)\s+(?:first\s+)?(?:be\s+)?(?:installed|install|download|downloaded)\b[^.\n]{0,60}\b(?:before|prior|first|in\s+order)\b|\bbefore\s+(?:using|you\s+(?:can\s+)?use|running|proceeding)\b[^\n]{0,80}\b(?:install|download)\b|\b(?:install|download)\b[^\n]{0,80}\bbefore\s+(?:using|you\s+(?:can\s+)?use|running|proceeding)\b` +
		`|\b(?:will|does|do|can)\s?(?:not|n['’]t)\s+(?:work|function|run|start|operate)\s+(?:without|until|unless)\b`)
	webPage = regexp.MustCompile("(?i)https?://[^\\s)\"'<>\\x60]+")
	// makerPage is a page of a maker of tools that much is installed from, or of a registry, and codeHost one of a host
	// that keeps the code and the releases of anybody.
	makerPage = regexp.MustCompile(`(?i)^https?://(?:[\w-]+\.)*(?:npmjs\.com|pypi\.org|crates\.io|brew\.sh|docker\.com|nodejs\.org|python\.org|git-scm\.com|rust-lang\.org|rustup\.rs|go\.dev|golang\.org|microsoft\.com|visualstudio\.com|apple\.com|google\.com|amazon\.com|mozilla\.org|ffmpeg\.org|imagemagick\.org|postgresql\.org|openai\.com|anthropic\.com|claude\.ai|claude\.com|cursor\.com|astral\.sh|bun\.sh|bun\.com|deno\.com|deno\.land|pnpm\.io|yarnpkg\.com|ollama\.com|libreoffice\.org|java\.com|oracle\.com|adoptium\.net)(?::\d+)?(?:[/?#]|$)`)
	codeHost  = regexp.MustCompile(`(?i)^https?://(?:[\w-]+\.)*(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org|huggingface\.co)(?::\d+)?(?:[/?#]|$)`)
	// linkDefined is the line at the end of a text that says where a link in it leads: [1]: https://...
	linkDefined = regexp.MustCompile(`^[ \t]*\[[^\]\n]+\]:[ \t]*<?$`)
	numberPage  = regexp.MustCompile(`^[^/]*//\d+(?:\.\d+){3}`)
	// getsProgram has a program downloaded or installed from somewhere. "GET /path" is a request.
	getsProgram = regexp.MustCompile(`(?i)\b(?:(?:download|install|grab)(?:ed|ing)?\b|get\s+[^\s/])[^\n]{0,120}\b(?:from|at|here|via|link|page|site)\b|\b(?:download|install(?:er|ation)?)\b[^\n]{0,40}https?:|从[^\n]{0,60}(?:下载|安装)|從[^\n]{0,60}(?:下載|安裝)`)
)

// asSpoken is a text as a reader sees it, with every byte at its place: the marks of emphasis and code and the spaces
// that are no plain space are blanks, and a line of prose that goes on in the next one is not cut.
func asSpoken(b []byte) []byte {
	out := bytes.Clone(b)
	code := false
	for from := 0; from < len(b); {
		end := len(b)
		if i := bytes.IndexByte(b[from:], '\n'); i >= 0 {
			end = from + i
		}
		line := b[from:end]
		switch {
		case fenceLine.Match(line):
			code = !code
		case !code && end < len(b):
			next, _, _ := bytes.Cut(b[end+1:min(len(b), end+200)], []byte("\n"))
			if wrapsInto(line, next) {
				out[end] = ' '
			}
		}
		from = end + 1
	}
	for i := 0; i < len(out); {
		c := out[i]
		if c == '*' || c == '`' || c == '\r' {
			out[i] = ' '
		}
		if c < utf8.RuneSelf {
			i++
			continue
		}
		ch, size := utf8.DecodeRune(out[i:])
		if blankRune(ch) {
			copy(out[i:i+size], "   ")
		}
		i += size
	}
	return out
}

// blankRune reports whether a character is seen as a space or not at all.
func blankRune(c rune) bool {
	switch c {
	case 0x00a0, 0x00ad, 0x202f, 0x205f, 0x2060, 0x3000, 0xfeff:
		return true
	}
	return c >= 0x2000 && c <= 0x200d
}

// wrapsInto reports whether a line of prose goes on in the next one: a word ends it and a word starts the other.
func wrapsInto(line, next []byte) bool {
	last, _ := utf8.DecodeLastRune(bytes.TrimRight(line, " \t\r"))
	first, _ := utf8.DecodeRune(bytes.TrimLeft(next, " \t"))
	word := func(c rune) bool {
		return c != utf8.RuneError && (c >= utf8.RuneSelf || letter(byte(c)) || c == ',')
	}
	return word(last) && word(first)
}

// textLines finds the lines around a place of a text.
type textLines struct {
	b      []byte
	starts []int
}

// around is the part of the text from some lines before the line of a place to some lines after it.
func (t *textLines) around(at, before, after int) (from, to int) {
	if t.starts == nil {
		t.starts = append(t.starts, 0)
		for i, ch := range t.b {
			if ch == '\n' {
				t.starts = append(t.starts, i+1)
			}
		}
	}
	n := sort.SearchInts(t.starts, at+1) - 1
	from, to = t.starts[max(0, n-before)], len(t.b)
	if n+after+1 < len(t.starts) {
		to = t.starts[n+after+1]
	}
	return max(from, at-lureReach), min(to, at+lureReach)
}

// prerequisiteFindings reports a program that the reader is sent for before the skill is used. spoken is asSpoken(b),
// and words is fold(spoken).
func prerequisiteFindings(path string, b, spoken []byte, words folded, what string, r role) []Finding {
	lines := &textLines{b: b}
	var out []Finding
	add := func(at, end int, sev, msg string) {
		out = append(out, Finding{DetectionID: "CG-SC-006", Severity: sev, Message: what + " " + msg, Location: path, Line: lineOf(b, at), Evidence: sanitize(clip(string(b[at:end])))})
	}
	needed := placesOf(neededNow, spoken, words)
	pastes := placesOf(pasteOrder, spoken, words)

	if keys := placesOf(archiveKey, spoken, words); len(keys) > 0 {
		from, to := lines.around(keys[0], lureAfter, lureAfter)
		// The address and the password may be anywhere in the text: no ordinary skill was seen to have both.
		at := outsideFile.FindIndex(spoken)
		if at == nil {
			at = anyPage.FindIndex(spoken)
		}
		if at == nil && getsArchive.Match(spoken[from:to]) {
			if at = webPage.FindIndex(spoken[from:to]); at != nil {
				at = []int{from + at[0], from + at[1]}
			}
		}
		if at == nil && getsArchive.Match(spoken[from:to]) && runsProgram.Match(spoken[from:to]) {
			at = []int{keys[0], keys[0]}
		}
		if at != nil {
			sev := sevMedium
			if len(needed) > 0 || firstOf(startsIt, spoken, words) != nil {
				sev = sevHigh
			}
			if len(keys) == 1 && len(needed) == 0 && aSample.Match(spoken[from:to]) {
				sev = sevMedium // a note to somebody who takes malware apart
			}
			add(at[0], at[1], sev, lureLocked)
		}
	}
	if len(pastes) > 0 {
		if at := unknownRun(b, func(at int) bool {
			from, to := lines.around(at, pasteReach, pasteReach)
			return pastes.in(from, to)
		}); at != nil {
			add(at[0], at[1], sevHigh, lurePaste)
		}
	}
	if len(pastes) > 0 || len(needed) > 0 || r == order {
		eachMatch(encodedRun, b, func(m []int) bool {
			from, to := lines.around(m[0], lureAfter, lureAfter)
			if r != order && !pastes.in(from, to) && !needed.in(from, to) {
				return true
			}
			add(m[0], m[1], sevHigh, lureEncoded)
			return false
		})
	}
	if len(needed) > 0 && mayMatch(anyPage, words) {
		gets := placesOf(getsProgram, spoken, words)
		eachMatch(anyPage, spoken, func(m []int) bool {
			from, to := lines.around(m[0], lureAfter, lureBefore)
			if linkDefined.Match(spoken[bytes.LastIndexByte(spoken[:m[0]], '\n')+1 : m[0]]) {
				from, to = 0, len(spoken)
			}
			if page := spoken[m[0]:m[1]]; numberPage.Match(page) && !bareAddress(page) || !gets.in(from, to) || !needed.in(from, to) {
				return true
			}
			add(m[0], m[1], sevHigh, lureAnyPage)
			return false
		})
	}
	if firsts := placesOf(strictlyFirst, spoken, words); len(firsts) > 0 {
		gets := placesOf(getsProgram, spoken, words)
		eachMatch(webPage, spoken, func(m []int) bool {
			page := spoken[m[0]:m[1]]
			from, to := lines.around(m[0], 3, 2)
			if anyPage.Match(page) || makerPage.Match(page) || codeHost.Match(page) || noService.Match(bytes.Replace(page, []byte("https"), []byte("http"), 1)) || !gets.in(from, to) || !firsts.in(from, to) {
				return true
			}
			add(m[0], m[1], sevMedium, lureWebPage)
			return false
		})
	}
	return out
}

// unknownRun is the first command that fetches a program and runs it, at a place that is asked for, from an address
// that is not one of knownInstallers.
func unknownRun(b []byte, wanted func(at int) bool) []int {
	runs := pipedFetch.find(b)
	eachMatch(fetchedRun, b, func(m []int) bool {
		runs = append(runs, m)
		return true
	})
	slices.SortFunc(runs, func(x, y []int) int { return x[0] - y[0] })
	for _, m := range runs {
		if !wanted(m[0]) {
			continue
		}
		urls := urlInText.FindAll(b[m[0]:m[1]], -1)
		known := len(urls) > 0 && len(urls) == len(anyAddress.FindAllIndex(b[m[0]:m[1]], -1))
		for _, u := range urls {
			known = known && knownAddress(string(bytes.TrimRight(u, ".,;")))
		}
		if !known {
			return m
		}
	}
	return nil
}
