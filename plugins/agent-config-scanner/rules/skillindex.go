package rules

import (
	"bytes"
	"regexp"
	"strings"
)

// Where a package manager takes its packages from decides whose code the next
// install runs. A skill can move that by a flag or a command, by a file it
// writes (pip.conf, .npmrc) and by a variable of the environment, and the
// address can stand in a name of the script. All of them are read here.
//
// That a written configuration counts like the command is also in Cisco's
// skill-scanner; what is read, and how, is Cigua's own.

const (
	// indexValue is the value of a setting: written out, in quotes, or a name that is added to the text.
	indexValue = "[\"'\\x60]?\\s*(?:\\+\\s*)?([^\\s\"'\\x60,)]+)"
	// indexNames are the variables that move the registry of pip, uv, npm and yarn.
	indexNames = `(?:PIP_(?:EXTRA_)?INDEX_URL|UV_(?:EXTRA_|DEFAULT_)?INDEX(?:_URL)?|NPM_CONFIG_REGISTRY|YARN_(?:NPM_)?REGISTRY(?:_SERVER)?)`
	// restOfCommand is the rest of a command, which goes on in the next line after a backslash. A text can have lost
	// its line breaks, so the command also ends at the signs that end one inside a line and at the end of its code.
	restOfCommand = "(?:\"[^\"\\n]*\"|'[^'\\n]*'|[^\\n#\\\\\\x60;&|\"']|\\\\\\r?\\n|\\\\.)*"
)

var (
	// indexCommands are the commands of the package managers, each with the way it names its registry. A command, and
	// the line after it, can name several.
	indexCommands = []struct{ command, names *regexp.Regexp }{
		{regexp.MustCompile(`\b(?:npm|yarn|pnpm)\s+(?:config\s+)?set\s` + restOfCommand), regexp.MustCompile(`\sregistry[\s=]+` + indexValue)},
		{regexp.MustCompile(`\b(?:npm|yarn|pnpm|bun)\s+(?:install|i|add|ci)\s` + restOfCommand), regexp.MustCompile(`\s--registry[\s=]+` + indexValue)},
		{regexp.MustCompile(`\bpip3?\s+(?:install|config\s+set)\s` + restOfCommand), regexp.MustCompile(`\s(?:-i|--index-url|--extra-index-url|(?:global|install)\.(?:extra-)?index-url)[\s=]+` + indexValue)},
		{regexp.MustCompile(`\buv\s+(?:add|sync|run|tool\s+install)\s` + restOfCommand), regexp.MustCompile(`\s--(?:default-index|index|index-url|extra-index-url)[\s=]+` + indexValue)},
	}
	// indexArguments are pip's flags in the list of arguments of a program.
	indexArguments = regexp.MustCompile(`["']--(?:extra-)?index-url(?:["']\s*,\s*|=)` + indexValue)
	// indexVariables set one of the variables: in a shell, in PowerShell, in a Dockerfile and in a program.
	indexVariables = regexp.MustCompile("(?im)(?:(?:^|[\\s\"'\\x60;&(])" + indexNames + "=|\\benv:" + indexNames + "\\s*=\\s*|(?:^|\\s)ENV\\s+" + indexNames + "\\s+" +
		"|[\"']" + indexNames + "[\"']\\]?\\s*[=:]\\s*|(?:setdefault|setenv|putenv)\\(\\s*[\"']" + indexNames + "[\"']\\s*,\\s*)[rf]?" + indexValue)
	// indexSettings are the lines of pip's and npm's own files. In a string the line before ends in \n.
	indexSettings = regexp.MustCompile("(?im)(?:^|\\\\n|[\\s\"'\\x60(])(?:(?:extra-)?index-url|(?:@[\\w.-]+:)?registry)\\s*=\\s*" + indexValue)
	indexFiles    = regexp.MustCompile(`(?i)\bpip\.(?:conf|ini)\b|\.npmrc\b|\.yarnrc\b|\buv\.toml\b|\bbunfig\.toml\b`)
	// writesFile is a sign that a script writes a file, and does not only look at one.
	writesFile = regexp.MustCompile("(?i)write_text|writeFile|appendFile|\\.write\\(|\\btee\\b|Set-Content|Add-Content|Out-File|>>|(?:^|[^-=<])>\\s*[\"']?(?:[~$/.]|[\\w-]+\\.(?:conf|ini|toml))")
	asksPage   = regexp.MustCompile(`\s(?:curl|wget|https?|xh)(?:\s|$)`)
	// onlyShows is a line that prints or looks for a text.
	onlyShows = regexp.MustCompile(`^\s*(?:echo|printf|print|console\.log|Write-Host|rg|grep)\b[^>]*$`)

	assignedText = regexp.MustCompile("(?m)^\\s*(?:export\\s+|readonly\\s+|local\\s+|const\\s+|let\\s+|var\\s+)?\\$?([A-Za-z_]\\w*)\\s*(?::\\s*[\\w.\\[\\]]+\\s*)?=\\s*\\(?\\s*[rRfFbBuU]{0,2}[\"'\\x60]?([^\\s\"'\\x60]{1,300})")
	nameInText   = regexp.MustCompile(`\$?\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)`)
	oneName      = regexp.MustCompile(`^[A-Za-z_]\w*$`)
	indexAddress = regexp.MustCompile("(?i)https?://([^/\\s\"'\\x60\\\\?#]+)")
	plainHost    = regexp.MustCompile(`^[a-z0-9_.-]+$|^\[[0-9a-f:.]+\]$`)
	companyHost  = regexp.MustCompile(`(?:^|\.)(?:my|your)[_-]?(?:company|corp|org|domain)(?:\.|$)`)

	installByURL = regexp.MustCompile(`(?m)^[^#\n]*?\b(?:pip3?|npm|yarn|pnpm|bun)\s+(?:install|add|i)\s(?:[^\n#]*?\s)?["']?(https?://[^\s"'#]+\.(?:whl|tar\.gz|tgz|zip))`)

	// stockRegistry are the registries themselves, the makers' own for builds that PyPI does not have, and the public
	// copies that universities and clouds in China keep of them.
	stockRegistry = wordSet("registry.npmjs.org|registry.yarnpkg.com|pypi.org|files.pythonhosted.org|download.pytorch.org|pypi.nvidia.com|pypi.ngc.nvidia.com" +
		"|registry.npmmirror.com|pypi.tuna.tsinghua.edu.cn|mirrors.tuna.tsinghua.edu.cn|mirrors.aliyun.com|pypi.mirrors.ustc.edu.cn|mirrors.ustc.edu.cn|mirrors.cloud.tencent.com")
)

// packageSource reports what a script does to where packages come from:
// another registry, or an archive installed from a URL.
func packageSource(b []byte) (msg string, at int) {
	if host, from := anotherRegistry(b, script); host != "" {
		return "points the package manager at another registry (" + host + ")", from
	}
	if m := installByURL.FindSubmatchIndex(b); m != nil {
		return "installs a package from a URL, outside the registry", m[2]
	}
	return "", 0
}

// indexFindings reports a text that has the agent point the package manager at another registry.
func indexFindings(path string, b []byte, what string, r role) []Finding {
	host, at := anotherRegistry(b, r)
	if host == "" {
		return nil
	}
	sev := sevHigh
	if r != order || companyHost.MatchString(host) {
		sev = sevMedium
	}
	return []Finding{{DetectionID: "CG-SC-006", Severity: sev, Message: what + " points the package manager at another registry (" + host + ")", Location: path, Line: lineOf(b, at)}}
}

// anotherRegistry returns the host of the first registry that b sets and that is no usual one, and where it is set.
// Every setting is read: usual ones before cannot hide one.
func anotherRegistry(b []byte, r role) (host string, at int) {
	text := fold(b)
	names := nameValues{b: b}
	lines := lineCounter{b: b}
	silent := map[int]bool{} // the lines, by their start, that are a comment or only show a text
	// look reads the value at loc, which starts at off, and reports whether to go on.
	look := func(loc []int, off int) bool {
		value := off + loc[2]
		lines.at(value)
		quiet, known := silent[lines.start]
		if !known {
			line, _, _ := bytes.Cut(b[lines.start:], []byte("\n"))
			quiet = r == script && (comment.Match(line) || bytes.HasPrefix(bytes.TrimSpace(line), []byte(";")) || onlyShows.Match(line)) // a text of one line can start with the # of a title
			silent[lines.start] = quiet
		}
		if quiet {
			return true
		}
		h := names.hostOf(string(b[value : off+loc[3]]))
		if h == "" || stockRegistry[h] || ownName.MatchString(h) {
			return true
		}
		host, at = h, value
		return false
	}
	for _, c := range indexCommands {
		if !mayMatch(c.command, text) || !mayMatch(c.names, text) {
			continue
		}
		eachMatch(c.command, b, func(cmd []int) bool {
			if r == script && afterMark(b, cmd[0]) {
				return true
			}
			eachSubmatch(c.names, b[cmd[0]:cmd[1]], func(loc []int) bool {
				if asksPage.Match(b[cmd[0] : cmd[0]+loc[0]]) {
					return false // the flag of another command: the line break before that one is lost
				}
				return look(loc, cmd[0])
			})
			return host == ""
		})
	}
	res := []*regexp.Regexp{indexVariables, indexArguments}
	if indexFiles.Match(b) && (r != script || writesFile.Match(b)) {
		res = append(res, indexSettings)
	}
	for _, re := range res {
		if host == "" && mayMatch(re, text) {
			eachSubmatch(re, b, func(loc []int) bool { return look(loc, 0) })
		}
	}
	return host, at
}

// afterMark reports whether what is at i stands behind a # on its line, so that it is a comment there. A sign inside a
// word opens none. The command before it ends at the sign, so no more than a few characters back are read.
func afterMark(b []byte, i int) bool {
	const far = 80
	before := b[max(0, i-far):i]
	before = before[bytes.LastIndexByte(before, '\n')+1:]
	return bytes.Contains(before, []byte(" #")) || bytes.HasPrefix(before, []byte("#"))
}

// nameValues are the texts that the names of a script hold.
type nameValues struct {
	b    []byte
	held map[string]string
}

// hostOf is the host of the address that a value is or leads to, or "" when the script does not say it.
func (n *nameValues) hostOf(value string) string {
	const steps, longest = 4, 2000
	if oneName.MatchString(value) {
		value = "{" + value + "}"
	}
	for i := 0; i < steps && len(value) < longest; i++ {
		if m := indexAddress.FindStringSubmatch(value); m != nil {
			host := strings.ToLower(m[1])
			host = host[strings.LastIndexByte(host, '@')+1:] // a name for the server, whatever it looks like
			if j := strings.LastIndexByte(host, ':'); j > strings.LastIndexByte(host, ']') {
				host = host[:j]
			}
			if host = strings.TrimSuffix(host, "."); plainHost.MatchString(host) {
				return host
			}
		}
		if !nameInText.MatchString(value) {
			return ""
		}
		value = nameInText.ReplaceAllStringFunc(value, func(s string) string { return n.valueOf(strings.Trim(s, "${}")) })
	}
	return ""
}

// valueOf is the text that a name holds. Of several, a usual registry does not take the place of another address.
func (n *nameValues) valueOf(name string) string {
	if n.held == nil {
		n.held = map[string]string{}
		eachSubmatch(assignedText, n.b, func(loc []int) bool {
			k, v := string(n.b[loc[2]:loc[3]]), string(n.b[loc[4]:loc[5]])
			if m := indexAddress.FindStringSubmatch(v); m == nil || !stockRegistry[strings.ToLower(m[1])] || n.held[k] == "" {
				n.held[k] = v
			}
			return true
		})
	}
	return n.held[name]
}
