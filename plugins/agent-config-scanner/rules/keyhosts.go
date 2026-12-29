package rules

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// This file knows a few keys by their names, and the hosts of the service that issues each. A key that goes to that
// service alone reaches no one who does not have it, so it is an ordinary use of the key: a request with curl to one of
// its hosts, or a script of the skill that is given the key and can reach no other host. What is not known to be so
// counts as a key that is sent away.

// keyHosts are the hosts that answer the API of the service that issues a key, by the usual name of the key. A host is
// one that the documentation of the service gives for its API (docs/detection-strategy.md lists the pages), and none
// that keeps what its users send where others can read it.
var keyHosts = map[string][]string{
	"ALPHAVANTAGE_API_KEY": {"www.alphavantage.co"},
	"FINNHUB_API_KEY":      {"finnhub.io", "api.finnhub.io"},
	"FMP_API_KEY":          {"financialmodelingprep.com"},
	"FRED_API_KEY":         {"api.stlouisfed.org"},
	"HELIO_API_KEY":        {"api.hel.io"},
	"OPENWEATHER_API_KEY":  {"api.openweathermap.org"},
}

// anyKey is a name that says nothing of the service. What the script that is given it calls its key does.
var anyKey = map[string]bool{"API_KEY": true, "APIKEY": true}

var (
	varName = regexp.MustCompile(`^\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))`)
	// issuedURL is an address with its host, which nothing but a path or a query follows.
	issuedURL = regexp.MustCompile(`^https://([a-z0-9.-]+)[/?][^\s"'\x60()<>\\]*$`)
	// curlPart is an option of curl that changes neither where a request goes nor what it carries.
	curlPart = regexp.MustCompile(`^\s+(?:-[sSfg]+|--(?:silent|show-error|fail|globoff|compressed)|(?:-X\s*|--request\s+)GET|(?:-m|--max-time|--connect-timeout)\s+\d+|` +
		`(?:-o|--output)\s+[\w./-]+|(?:-w|--write-out)\s+'[^'\n]*'|(?:-H|--header)\s*["'](?i:accept|content-type):\s*[\w/+.;=* -]+["'])`)
	curlURL = regexp.MustCompile(`^\s+(?:"(https?://[^"\s]*)"|'(https?://[^'\s]*)'|(https?://[^\s"'\x60;|&()<>]*))`)
	curlEnd = regexp.MustCompile(`^\s*(?:$|[)\x60;|&>])`)
	// passesOn is a parameter that has the service send its answer, or the reader, to another address.
	passesOn = regexp.MustCompile(`(?i)://|%3a(?:%2f|/)|/(?:redirect|proxy|forward|goto|out|callback|webhook)\w*(?:[/?]|$)|=[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}(?:[&/:]|$)|[?&][\w.-]*(?:redirect|callback|webhook|proxy|forward|return|continue|target|dest|next|url|uri|host)[\w.-]*=`)
	// sendsOn is a program after a pipe that takes what curl prints over the network.
	sendsOn  = regexp.MustCompile(`(?i)\b(?:nc|ncat|netcat|socat|telnet|ssh|scp|sftp|ftp|curl|wget|openssl|xargs|tee)\b|/dev/(?:tcp|udp)\b`)
	joinLine = regexp.MustCompile(`\\\r?\n[ \t]*`)
)

// keyAt is the name of the variable that a text starts with, or "".
func keyAt(text []byte) string {
	m := varName.FindSubmatch(text)
	if m == nil {
		return ""
	}
	return string(m[1]) + string(m[2])
}

// wholeCommand is the command that starts at a place of a text, with the lines that it goes on in.
func wholeCommand(b []byte, at int) string {
	end := at
	for end < len(b) {
		n := bytes.IndexByte(b[end:], '\n')
		if n < 0 {
			end = len(b)
			break
		}
		end += n
		if !bytes.HasSuffix(bytes.TrimSuffix(b[at:end], []byte("\r")), []byte(`\`)) || end-at > maxStmtBytes {
			break
		}
		end++
	}
	return joinLine.ReplaceAllString(string(b[at:end]), " ")
}

// toIssuer reports whether a command is a request with curl that takes a key only to the service that issues it.
func toIssuer(cmd, key string) bool {
	hosts := keyHosts[key]
	rest, ok := strings.CutPrefix(cmd, "curl")
	if !ok || hosts == nil {
		return false
	}
	urls := 0
	for !curlEnd.MatchString(rest) {
		if m := curlURL.FindStringSubmatch(rest); m != nil {
			u := issuedURL.FindStringSubmatch(m[1] + m[2] + m[3])
			if u == nil || !slices.Contains(hosts, u[1]) || passesOn.MatchString(strings.TrimPrefix(u[0], "https://")) {
				return false
			}
			urls++
			rest = rest[len(m[0]):]
			continue
		}
		part := curlPart.FindString(rest)
		if strings.Contains(part, "%{") && strings.Contains(part, "url") {
			return false // -w '%{url}' prints the address, with the key in it
		}
		if rest = rest[len(part):]; part == "" || rest != "" && rest[0] != ' ' && rest[0] != '\t' && !curlEnd.MatchString(rest) {
			return false
		}
	}
	return urls > 0 && !secretRef.MatchString(rest) && !sendsOn.MatchString(rest)
}

var (
	// handsOver is a script of the skill that python runs with a key among its arguments: what stands before the
	// command, the script, and its arguments.
	handsOver = regexp.MustCompile(`^\s*(?:[-*>]\s+)?(?:\$\s+|\x60)?(?:\w+=\$\(\s*)?python3?\s+((?:\./)?[\w-]+(?:/[\w-]+)*\.py)((?:\s+(?:"\$\{?\w+\}?"|\$\{?\w+\}?|"[\w:./, -]*"|[\w:./,=-]+))+)\s*(?:>\s*[\w./-]+\s*)?[)\x60]?\s*$`)
	// elsewhere is what makes python, or the script, another one than the skill has, or sends its requests by another way.
	elsewhere = regexp.MustCompile(`(?im)_proxy\b|\bPYTHON[A-Z]+\s*=|\bREQUESTS_CA_BUNDLE\b|\b(?:alias|function)\s+python|\bpython3?\s*\(\)|(?:^|[;&|(])\s*(?:cd|pushd)\s`)
)

// handedToIssuer reports whether the line of b at a place gives a key to a script of the skill below root that can
// reach no other host than those of the service that issues the key.
func handedToIssuer(c *blocks, at int, root, key string) bool {
	b := c.b
	if root == "" || !anyKey[key] && keyHosts[key] == nil {
		return false
	}
	start := bytes.LastIndexByte(b[:at], '\n') + 1
	m := handsOver.FindSubmatch(lineAfter(b, start))
	if m == nil || elsewhere.Match(b) || writesModule.Match(b) || !c.startsCommand(start, false) {
		return false
	}
	for _, v := range shVar.FindAllSubmatch(m[2], -1) {
		if string(v[1]) != key && secretRef.Match(append([]byte("$"), v[1]...)) {
			return false // another secret beside it
		}
	}
	name := string(m[1])
	places := keyPlaces(string(m[2]), key)
	base := regexp.QuoteMeta(filepath.Base(name))
	if regexp.MustCompile(`(?:>>?|\btee\b|\s-[a-zA-Z]*[oO]|--output|\bcp\b|\bmv\b|\bln\b|\bsed\s+-i|\bpatch\b)[^\n]*\b` + base).Match(b) {
		return false // the text writes it first
	}
	path := root
	for _, part := range strings.Split(strings.TrimPrefix(name, "./"), "/") {
		path = filepath.Join(path, part)
		if info, err := os.Lstat(path); err != nil || info.Mode()&os.ModeSymlink != 0 {
			return false
		}
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxFileSize {
		return false
	}
	code, err := readFile(path)
	if err != nil {
		return false
	}
	if anyKey[key] {
		if key = onlyKeyOf(code); key == "" {
			return false
		}
	}
	code = styledNames(code)
	return !hidesModule(filepath.Dir(path)) && reachesOnly(code, keyHosts[key]) && keepsKey(code, places) && !installsOther(b, root)
}

var shArg = regexp.MustCompile(`"[^"]*"|\S+`)

// keyPlaces are the places of a key among the arguments of a script, or nil when they are not known.
func keyPlaces(args, key string) []int {
	var out []int
	for i, w := range shArg.FindAllString(args, -1) {
		if w[0] == '$' {
			return nil // without quotes it may be more than one, or none
		}
		if keyAt([]byte(strings.Trim(w, `"`))) == key {
			out = append(out, i+1)
		}
	}
	return out
}

// onlyKeyOf is the one key with a known service that a script names, or "".
func onlyKeyOf(code []byte) string {
	found := ""
	for name := range keyHosts {
		if regexp.MustCompile(`\b` + name + `\b`).Match(code) {
			if found != "" {
				return ""
			}
			found = name
		}
	}
	return found
}

// What a string of a script says of an address, as ownPieces writes it.
const (
	urlHost0  = "\x01" // an address of the service that ends in its host
	urlPath   = "\x02" // one with a path, so that what follows cannot change the host
	urlOthers = "\x03" // any other address
	runsCode  = "\x04" // no address, but values in braces that may run something
)

var (
	// plainModules are the modules that a script can have: they start no program and make no request.
	plainModules = wordSet("__future__|abc|argparse|calendar|collections|copy|csv|dataclasses|datetime|decimal|enum|functools|itertools|json|math|os|pathlib|random|re|requests|statistics|string|sys|textwrap|time|traceback|typing|urllib.parse|uuid|warnings|zoneinfo")
	wholeModules = wordSet("os|sys|requests") // which only a whole import of names as they are gives
	importsAll   = regexp.MustCompile(`^import\s+(.*)$`)
	importsFrom  = regexp.MustCompile(`^from\s+([\w.]+)\s+import\s+([\w\s,()]+)$`)
	// reflects is what can call a function by another name, change one, or run a text.
	reflects = regexp.MustCompile(`\b(?:eval|exec|compile|globals|locals|vars|getattr|setattr|delattr|breakpoint|help|input|importlib|__\w*(?:import|dict|class|builtins|bases|subclasses|globals|code|getattribute)\w*__)\b`)
	usesOS   = regexp.MustCompile(`\bos\b(\.path\.\w+|\.environ\.get\b|\.environ\s*\[\s*'\w?'\s*\](?:\s*[^=\s]|\s*$|\s*==)|\.getenv\b|\.makedirs\b|\.linesep\b)?`)
	usesSys  = regexp.MustCompile(`\bsys\b(\.(?:argv|stderr|stdout|exit)\b)?`)
	usesHTTP = regexp.MustCompile(`\brequests\b(?:(\.(?:exceptions(?:\.\w+)?|RequestException|HTTPError|Timeout|ConnectionError|Response)\b)|\.(?:get|post)(\())?`)
	sendsBy  = regexp.MustCompile(`\*\*|\b(?:proxies|verify|cert|hooks)\b`)
	anyHost  = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*):/*([^\s/?#"'<>)\]]*)`)
	onlyText = regexp.MustCompile(`^(?:'\w?/?'|[\x01-\x03])$`)
	ownTerm  = regexp.MustCompile(`^(?:(?:self|cls|[A-Z]\w*)\.)?([A-Za-z_]\w*)$`)
)

// reachesOnly reports whether a script of Python can make requests to the given hosts alone. Every request is one of
// the module requests, whose address starts with one of the hosts as the script writes it.
func reachesOnly(code []byte, hosts []string) bool {
	if bytes.ContainsAny(code, urlHost0+urlPath+urlOthers+runsCode) {
		return false
	}
	ps, ok := pyPiecesAs(code, func(text string, holds bool) (string, bool) { return addressPiece(text, holds, hosts), true })
	if !ok {
		return false
	}
	u := &ownURLs{ps: ps, known: map[string]string{}}
	requests := false
	for _, p := range ps {
		if strings.HasPrefix(p.text, "import ") || strings.HasPrefix(p.text, "from ") {
			if !plainImport(p.text) {
				return false
			}
			continue
		}
		if onlyText.MatchString(p.text) {
			continue // the description of a function
		}
		if strings.ContainsAny(p.text, urlOthers+runsCode) || reflects.MatchString(p.text) || !eachHas(usesOS, p.text) || !eachHas(usesSys, p.text) {
			return false
		}
		for _, m := range usesHTTP.FindAllStringSubmatchIndex(p.text, -1) {
			if m[2] >= 0 {
				continue
			}
			if m[4] < 0 {
				return false // the module, or a function of it, under another name
			}
			end := bracketEnd(p.text, m[4])
			args := splitArgs(p.text[m[4]+1 : max(m[4]+1, end-1)])
			if len(args) == 0 || sendsBy.MatchString(strings.Join(args, ",")) || u.of(strings.TrimPrefix(args[0], "url="), 0) == "" {
				return false
			}
			requests = true
		}
	}
	return requests
}

// eachHas reports whether every match of a pattern has its first group, which is a use that is known.
func eachHas(re *regexp.Regexp, text string) bool {
	for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
		if m[2] < 0 && (m[0] == 0 || text[m[0]-1] != '.') {
			return false
		}
	}
	return true
}

// plainImport reports whether an import brings only modules that are known to send nothing.
func plainImport(text string) bool {
	var modules []string
	if m := importsFrom.FindStringSubmatch(text); m != nil {
		if wholeModules[m[1]] {
			return false
		}
		modules = []string{m[1]}
	} else if m := importsAll.FindStringSubmatch(text); m != nil {
		for _, name := range strings.Split(m[1], ",") {
			modules = append(modules, strings.TrimSpace(name)) // "x as y" is no name of the list
		}
	}
	for _, name := range modules {
		if !plainModules[name] {
			return false
		}
	}
	return len(modules) > 0
}

// globText is a path in which no character stands for others.
func globText(path string) string { return globSigns.ReplaceAllString(path, `\$0`) }

var globSigns = regexp.MustCompile(`[*?\[\\]`)

// addressPiece is what ownPieces holds for a string. holds says that it has values in braces.
func addressPiece(text string, holds bool, hosts []string) string {
	fixed := text
	name := ""
	if holds {
		if _, ok := namesInside(text); !ok || runsMore(text) {
			return runsCode
		}
		fixed = bracesOut(text)
		if m := leadsWith.FindStringSubmatch(text); m != nil {
			name, fixed = m[1]+"+", bracesOut(m[2])
		}
	}
	written := "'x'"
	switch {
	case strings.Contains(fixed, `\`) && escapes.MatchString(fixed):
		return urlOthers
	case strings.HasPrefix(fixed, "/") && !strings.HasPrefix(fixed, "//") || strings.HasPrefix(fixed, "?"):
		written = "'/'"
	case fixed == "":
		written = "''"
	}
	if !strings.Contains(fixed, "//") {
		return name + written
	}
	if name == "" {
		for _, h := range hosts {
			if rest, ok := strings.CutPrefix(fixed, "https://"+h); ok && !strings.ContainsAny(rest, " \t\n") && !passesOn.MatchString(rest) {
				if rest == "" {
					return urlHost0
				}
				if rest[0] == '/' || rest[0] == '?' {
					return urlPath
				}
			}
		}
	}
	if strings.ContainsAny(strings.TrimSpace(fixed), " \t\n") && tellsOwn(fixed, hosts) {
		return name + "'x'"
	}
	return urlOthers
}

var (
	leadsWith = regexp.MustCompile(`(?s)^\{((?:(?:self|cls|[A-Z]\w*)\.)?[A-Za-z_]\w*)\}(.*)$`)
	escapes   = regexp.MustCompile(`\\(?:[xuUN0-7]|\r?\n)`)
)

// runsMore reports whether the values in the braces of a string name a function or a module that could send something.
func runsMore(text string) bool {
	codes := inBracesOut.FindAllString(text, -1)
	if strings.ContainsAny(bracesOut(text), "{}") {
		codes = []string{text} // braces in braces, or some that stand for themselves
	}
	for _, code := range codes {
		if reflects.MatchString(code) || usesHTTP.MatchString(code) || !eachHas(usesOS, code) || !eachHas(usesSys, code) {
			return true
		}
	}
	return false
}

// tellsOwn reports whether every address in a message is on the domain of one of the hosts.
func tellsOwn(text string, hosts []string) bool {
	for _, m := range anyHost.FindAllStringSubmatch(text, -1) {
		if !strings.Contains(m[0], "//") {
			continue
		}
		if !slices.ContainsFunc(hosts, func(h string) bool {
			labels := strings.Split(h, ".") // the hosts of the table have a suffix of one label
			domain := strings.Join(labels[len(labels)-2:], ".")
			return m[2] == domain || strings.HasSuffix(m[2], "."+domain)
		}) {
			return false
		}
	}
	return true
}

// ownURLs follows the names that hold an address of the service.
type ownURLs struct {
	ps    []piece
	known map[string]string
}

// of is what an expression is: an address of the service, with a path or without one, or "".
func (u *ownURLs) of(expr string, depth int) string {
	terms := strings.Split(strings.TrimSpace(expr), "+")
	first := strings.TrimSpace(terms[0])
	is := ""
	if first == urlHost0 || first == urlPath {
		is = first
	} else if m := ownTerm.FindStringSubmatch(first); m != nil {
		is = u.name(m[1], depth+1)
	}
	for _, t := range terms[1:] {
		switch t = strings.TrimSpace(t); {
		case is == "" || !plainTerm.MatchString(t):
			return ""
		case is == urlHost0 && t == "'/'":
			is = urlPath
		case is == urlHost0 && t != "''":
			return "" // it would go on with the host
		}
	}
	return is
}

var plainTerm = regexp.MustCompile(`^(?:'[^']*'|[\w.]+(?:\([\w., ]*\))?)$`)

// name is what a name holds, when every place of the script that gives it a value gives it such an address.
func (u *ownURLs) name(name string, depth int) string {
	if is, ok := u.known[name]; ok {
		return is
	}
	if depth > maxPickDepth {
		return ""
	}
	u.known[name] = ""
	word := regexp.QuoteMeta(name)
	sets := regexp.MustCompile(`^(?:[\w.]+\.)?` + word + `(?:\s*:\s*\w+)?\s*=([^=].*)$`)
	// binds is any other way to give it a value.
	binds := regexp.MustCompile(`\b` + word + `\s*(?:[-+*/%|&]|//|:)?=(?:[^=]|$)|^(?:async\s+)?for\b.*\b` + word + `\b.*\bin\b|\bas\s+` + word + `\b|\blambda\b[^:]*\b` + word + `\b|^(?:async\s+)?def\b.*\b` + word + `\b|^(?:import|from|class|del|global|nonlocal)\b.*\b` + word + `\b|^[^=(]*\b` + word + `\b[^=(]*,[^=(]*=[^=]|^[^=(]*,[^=(]*\b` + word + `\b[^=(]*=[^=]|\bfor\b[^:]*\b` + word + `\b[^:]*\bin\b`)
	is := ""
	for _, p := range u.ps {
		if m := sets.FindStringSubmatch(p.text); m != nil {
			v := u.of(m[1], depth)
			if v == "" {
				return ""
			}
			if is == "" || v == urlHost0 {
				is = v
			}
			continue
		}
		if binds.MatchString(p.text) {
			return ""
		}
	}
	u.known[name] = is
	return is
}

// splitArgs cuts the arguments of a call apart, in a text whose strings hold no bracket and no comma.
func splitArgs(text string) []string {
	var out []string
	depth, from := 0, 0
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, strings.TrimSpace(text[from:i]))
				from = i + 1
			}
		}
	}
	if t := strings.TrimSpace(text[from:]); t != "" {
		out = append(out, t)
	}
	return out
}
