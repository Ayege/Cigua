package rules

import (
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// This file reads a statement of Python, JavaScript, Ruby, Perl or PHP for
// the flow of skillflow.go. Names are compared as they are after the imports
// and assignments of the text have said what they stand for.

type sinkKind uint8

const (
	notSink     sinkKind = iota
	runsText             // runs the text it is given, or any command in it
	runsCommand          // runs a command: its first argument, or a program and its script
	runsFile             // runs or loads a file
	runsFirst            // runs its first argument when it is a text, and calls it when it is a function
	runsNamed            // calls the function that an argument names
	runsPattern          // runs its second argument when the pattern before it says so
)

// flowSinks are the names that run what they are given, in every language.
var flowSinks = map[string]sinkKind{
	"os.system": runsText, "os.popen": runsText, "commands.getoutput": runsText, "commands.getstatusoutput": runsText,
	"subprocess.getoutput": runsText, "subprocess.getstatusoutput": runsText, "asyncio.create_subprocess_shell": runsText,
	"child_process.exec": runsText, "child_process.execSync": runsText,
	"vm.runInNewContext": runsText, "vm.runInThisContext": runsText, "vm.runInContext": runsText, "vm.Script": runsText,
	"vm.compileFunction": runsText, "vm.SourceTextModule": runsText,
	"pickle.loads": runsText, "cPickle.loads": runsText, "dill.loads": runsText, "pickle.load": runsText, "cPickle.load": runsText, "dill.load": runsText,
	"marshal.loads": runsText, "marshal.load": runsText,
	"Invoke-Expression": runsText, "iex": runsText, "Kernel.system": runsText, "Kernel.exec": runsText, "Kernel.eval": runsText, "IO.popen": runsText,
	"subprocess.run": runsCommand, "subprocess.call": runsCommand, "subprocess.check_call": runsCommand, "subprocess.check_output": runsCommand,
	"subprocess.Popen": runsCommand, "asyncio.create_subprocess_exec": runsCommand, "pty.spawn": runsCommand,
	"child_process.spawn": runsCommand, "child_process.spawnSync": runsCommand, "child_process.execFile": runsCommand,
	"child_process.execFileSync": runsCommand, "child_process.fork": runsCommand, "Open3.capture2": runsCommand, "Open3.capture3": runsCommand,
	"Open3.popen3": runsCommand,
	"execfile":     runsFile, "runpy.run_path": runsFile, "ctypes.CDLL": runsFile, "ctypes.cdll.LoadLibrary": runsFile, "process.dlopen": runsFile,
	"importlib.util.spec_from_file_location": runsFile, "importlib.machinery.SourceFileLoader": runsFile,
}

// bareSinks are the names of a language that are sinks as they stand.
var bareSinks = map[flowLang]map[string]sinkKind{
	langPy: {wordExec: runsText, wordEval: runsText},
	langJS: {wordEval: runsText, "Function": runsText, "require": runsFile, "import": runsFile, "setTimeout": runsFirst, "setInterval": runsFirst},
	langRb: {shellString: runsText, "Process.spawn": runsText, "Process.exec": runsText, wordEval: runsText, "instance_eval": runsText, "class_eval": runsText, "module_eval": runsText, wordExec: runsText, "system": runsText, "spawn": runsText},
	langPl: {shellString: runsText, wordEval: runsText, "system": runsText, wordExec: runsText},
	langPHP: {wordEval: runsText, wordExec: runsText, "system": runsText, "passthru": runsText, "shell_exec": runsText, "popen": runsText, "proc_open": runsText, "assert": runsText, "create_function": runsText,
		shellString: runsText, "include": runsFile, "include_once": runsFile, "require": runsFile, "require_once": runsFile, "preg_replace": runsPattern,
		"call_user_func": runsNamed, "call_user_func_array": runsNamed, "array_map": runsNamed, "array_walk": runsNamed, "array_filter": runsNamed, "array_reduce": runsNamed,
		"usort": runsNamed, "uasort": runsNamed, "uksort": runsNamed, "register_shutdown_function": runsNamed, "reflectionfunction": runsNamed},
	langPS: {"iex": runsText, "Invoke-Expression": runsText},
}

// rubyNamed are the methods of any object of Ruby that call, or return, the method that their first argument names.
var rubyNamed = map[string]bool{"send": true, "public_send": true, "__send__": true, "method": true, "public_method": true}

// flowSources are the calls that bring in what a server sends.
var (
	flowSources = map[string]bool{
		"urllib.urlopen": true, "urllib.urlretrieve": true, "urlopen": true, "urlretrieve": true, "wget.download": true,
		"http.get": true, "https.get": true, "http.request": true, "https.request": true, "undici.request": true, "undici.fetch": true,
	}
	// bareSources are the names of a language that bring in what a server sends.
	bareSources = map[flowLang]map[string]bool{
		langJS:  {"fetch": true, "axios": true, "got": true, "XMLHttpRequest": true, "$.get": true, "$.ajax": true, "$.getScript": true, "jQuery.get": true, "jQuery.ajax": true, "needle": true, "superagent": true},
		langPS:  {"Invoke-WebRequest": true, "iwr": true, "Invoke-RestMethod": true, "irm": true, "Net.WebClient": true, "WebClient": true, "Start-BitsTransfer": true},
		langPHP: {"curl_exec": true},
		langRb:  {"URI.open": true},
	}
	// flowMods are the modules whose names an assignment may give to another name.
	flowMods = map[string]bool{"os": true, "subprocess": true, "child_process": true, "vm": true, "pickle": true, "asyncio": true, "requests": true, "httpx": true,
		"urllib": true, "urllib2": true, "urllib3": true, "http": true, "https": true, "base64": true, "binascii": true, "zlib": true, "gzip": true, "bz2": true,
		"lzma": true, "codecs": true, "builtins": true, "importlib": true, "ctypes": true, "runpy": true, "pty": true, "commands": true, "util": true, "aiohttp": true,
		"axios": true, "undici": true, "marshal": true}
	flowSourcePrefixes = []string{"requests.", "httpx.", "aiohttp.", "urllib3.", "http.client.", "urllib.request.", "urllib2.", "axios.", "got.", "pycurl.",
		"grequests.", "treq.", "Net.HTTP", "LWP.", "HTTP.Tiny", "ky.", "node-fetch"}
	// flowSourceEnds are calls of a client that is made and kept in a name.
	flowSourceEnds = map[string]bool{"urlopen": true, "urlretrieve": true, "DownloadString": true, "DownloadFile": true, "DownloadData": true, "getresponse": true}
	// urlOpeners open a file, or an address, that they are given: they fetch when it is an address.
	urlOpeners = map[flowLang]map[string]bool{
		langPHP: {"file_get_contents": true, "fopen": true, "file": true, "readfile": true, "fpassthru": true, "simplexml_load_file": true},
		langRb:  {wordOpen: true, "URI.open": true, "IO.read": true},
	}
	// lwpCalls are the functions that LWP::Simple gives to a Perl text.
	lwpCalls = map[string]bool{"get": true, "getstore": true, "mirror": true, "getprint": true}
	// flowDecoders are the calls, by their last word, that turn an encoded string into text or bytes.
	flowDecoders = map[string]bool{
		"b64decode": true, "b32decode": true, "b16decode": true, "a85decode": true, "b85decode": true, "decodebytes": true, "decodestring": true,
		"standard_b64decode": true, "urlsafe_b64decode": true, "unhexlify": true, "a2b_base64": true, "a2b_hex": true, "a2b_uu": true, "fromhex": true,
		"atob": true, "fromCharCode": true, "FromBase64String": true, "decompress": true, "decompressobj": true, "base64_decode": true, "decode64": true,
		"decode_base64": true, "strict_decode64": true, "urlsafe_decode64": true, "str_rot13": true, "gzinflate": true, "gzuncompress": true,
		"gzdecode": true, "hex2bin": true, "getdecoder": true, "decrypt": true,
	}
	// flowPlain are the parts of a response that hold no code.
	flowPlain = map[string]bool{"status_code": true, "status": true, "ok": true, "headers": true, "url": true, "reason": true, "elapsed": true, "encoding": true,
		"cookies": true, "history": true, "raise_for_status": true, "closed": true, "statusText": true, "statusCode": true, "redirected": true, "version": true}
	// flowHosts are the names that stand for the global object.
	flowGlobals = map[string]bool{"builtins": true, "__builtins__": true, "window": true, "globalThis": true, "global": true}
)

var (
	flowNames      = regexp.MustCompile(`[A-Za-z_$][\w$]*(?:\s*(?:\.|::)\s*[A-Za-z_$][\w$]*)*`)
	flowNamesColon = regexp.MustCompile(`[A-Za-z_$][\w$]*(?:\s*::\s*[A-Za-z_$][\w$]*)*`)
	flowNamesPS    = regexp.MustCompile(`[A-Za-z_$][\w$-]*(?:\s*(?:\.|::)\s*[A-Za-z_$][\w$-]*)*`)
	flowLiteral    = regexp.MustCompile(`"(?:[^"\\\n]|\\.){0,1000}"|'(?:[^'\\\n]|\\.){0,1000}'|\x60[^\x60\n]{0,1000}\x60`)
	rewriteMod     = regexp.MustCompile(`(?:\b__import__|\bimportlib\s*\.\s*import_module|\brequire)\s*\(\s*['"](?:node:)?([\w@][\w./@-]*)['"]\s*\)`)
	rewriteAttr    = regexp.MustCompile(`\bgetattr\s*\(\s*([\w.]+)\s*,\s*['"](\w+)['"]\s*\)`)
	rewriteMods    = regexp.MustCompile(`\bsys\s*\.\s*modules\s*\[\s*['"]([\w.]+)['"]\s*\]`)
	joinLiterals   = regexp.MustCompile(`(["'])([\w:/-]*)["']\s*\+?\s*["']([\w:/-]*)["']`)
	readStdinFile  = regexp.MustCompile(`\b(?:\w+\.)?readFileSync\s*\(\s*(?:0|['"]/dev/stdin['"])\s*`)
	rewriteItem    = regexp.MustCompile(`(?:\b(?:globals|locals|vars)\s*\(\s*\)|\b__builtins__|\bbuiltins\s*\.\s*__dict__)\s*\[\s*['"](\w+)['"]\s*\]`)
	decodeLit      = regexp.MustCompile(`\.\s*decode\s*\(\s*['"](?:rot_?13|hex|base64|base64_codec|hex_codec|zlib|zlib_codec|bz2|uu|uu_codec)['"]`)
	bufferDecode   = regexp.MustCompile(`\bBuffer\s*(?:\.\s*from)?\s*\([^)]{0,1000}['"](?:base64|base64url|hex)['"]`)
	rubyURIRead    = regexp.MustCompile(`\bURI\s*(?:\.\s*parse\s*)?\([^()]*\)\s*\.\s*(?:read|open)\b`)
	useLWP         = regexp.MustCompile(`^use\s+LWP::Simple\b`)
	shellFlag      = regexp.MustCompile(`\bshell\s*[=:]\s*(?:True|true|1)\b`)
	// executableFlag is the option of subprocess that names the program that runs, whatever the first word is.
	executableFlag = regexp.MustCompile(`\bexecutable\s*=\s*`)
	callMark       = regexp.MustCompile(`^\s*\(`)
	arrowParams    = regexp.MustCompile(`(?:\(([^()]{0,200})\)|\b([A-Za-z_$][\w$]*))\s*=>|\bfunction\s*\w*\s*\(([^()]{0,200})\)`)
	promisified    = regexp.MustCompile(`^(?:util\s*\.\s*)?promisify\s*\(\s*([\w.$]+)\s*\)$`)
	bareName       = regexp.MustCompile(`^[A-Za-z_$][\w$]*(?:\s*(?:\.|::)\s*[A-Za-z_$][\w$]*)*$`)
	flowPyDef      = regexp.MustCompile(`^(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*(?:->[^:]*)?:?`)
	jsDef          = regexp.MustCompile(`^(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*\{?|^(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?function\s*\w*\s*\(([^)]*)\)\s*(?::[^=>{]*)?\{?|^(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(([^()]*)\)\s*(?::[^=>{]*)?=>\s*\{?|^(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?([A-Za-z_$][\w$]*)\s*=>\s*\{?`)
	rbDef          = regexp.MustCompile(`^def\s+([A-Za-z_]\w*[?!]?)\s*\(?([^)]*)\)?`)
	importPy       = regexp.MustCompile(`^import\s+([\w.]+(?:\s+as\s+\w+)?(?:\s*,\s*[\w.]+(?:\s+as\s+\w+)?)*)\s*$`)
	fromPy         = regexp.MustCompile(`^from\s+([\w.]+)\s+import\s+\(?\s*([^()]+?)\s*\)?\s*$`)
	importJS       = regexp.MustCompile(`^import\s+(?:([\w$]+)\s*,?\s*)?(?:\*\s+as\s+([\w$]+)|\{([^}]*)\})?\s*from\s*['"](?:node:)?([^'"]+)['"]`)
	forStmt        = regexp.MustCompile(`^(?:async\s+)?for\s+(?:await\s+)?\(?\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\b[^;]*?\b(?:in|of)\b(.*)$`)
	withStmt       = regexp.MustCompile(`^(?:async\s+)?with\b(.*)$`)
	asName         = regexp.MustCompile(`\bas\s+([A-Za-z_]\w*)`)
	destructure    = regexp.MustCompile(`^(?:const|let|var)\s+[{\[]([^}\]]*)[}\]]\s*=((?:[^=>].*)?)$`)
	tupleAssign    = regexp.MustCompile(`^([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)+)\s*=((?:[^=].*)?)$`)
	oneAssign      = regexp.MustCompile(`^(?:(?:const|let|var|final|async|export|static|global|nonlocal|my|our)\s+)*(\$?[A-Za-z_$][\w$]*(?:\s*(?:\.|::)\s*[A-Za-z_$][\w$]*)*)(?:\s*\[[^\]]*\])*\s*(?::\s*[^=]{1,60}?)?(?:[-+*/%&|^]|\*\*|//|<<|>>|\?\?|\|\|)?=((?:[^=>].*)?)$`)
	writeCall      = regexp.MustCompile(`\b(?:open|fopen)\s*\(\s*([^,()]+?)\s*,\s*['"][^'"]*[wax][^'"]*['"]|\bcreateWriteStream\s*\(\s*([^,()]+?)\s*[,)]`)
	pathlibWrite   = regexp.MustCompile(`\bPath\s*\(\s*([^()]+?)\s*\)\s*\.\s*write_(?:bytes|text)\s*\(`)
	// pathlibOpen opens the file of a path that a name holds, to write it.
	pathlibOpen = regexp.MustCompile(`\b([A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*)\s*\.\s*open\s*\(\s*(?:mode\s*=\s*)?['"][^'"]*[wax][^'"]*['"]`)
	// joinsPath is an expression of Python that ends in the name of a file below a directory, and holdsPath the same for a file alone.
	joinsPath = regexp.MustCompile(`(?:/|\bjoin(?:path)?\s*\([^()]*(?:\([^()]*\)[^()]*)*,)\s*['"]([^'"{}$]+)['"]\s*\)*\s*$`)
	holdsPath = regexp.MustCompile(`^(?:[A-Za-z_]\w*\s*\.\s*)?(?:Pure)?(?:Posix|Windows)?Path\s*\(\s*['"]([^'"{}$]+)['"]\s*\)$`)
	savesFile = map[string]bool{"writeFileSync": true, "writeFile": true, "appendFileSync": true, "appendFile": true, "outputFile": true, "outputFileSync": true, "file_put_contents": true}
	savesURL  = map[string]bool{"getstore": true, "mirror": true, "urlretrieve": true, "download": true, "DownloadFile": true, "Start-BitsTransfer": true, "DownloadFileAsync": true}
)

// canon gives the name that a name stands for after the imports and
// assignments of the text.
func (f *flow) canon(name string) string {
	name = strings.Join(strings.Fields(name), "")
	name = strings.ReplaceAll(name, "::", ".")
	if f.lang == langJS {
		name = strings.ReplaceAll(name, ".default.", ".") // the module as import() gives it
	}
	if f.lang == langPHP {
		return strings.ToLower(name) // PHP finds a function and a class in any case; a value is found by the name as it is written
	}
	first, rest, dotted := strings.Cut(name, ".")
	if a, ok := f.aliasFor(first); ok {
		first = a
	}
	for flowGlobals[first] && dotted {
		first, rest, dotted = strings.Cut(rest, ".")
	}
	if dotted {
		return first + "." + rest
	}
	return first
}

func lastWord(name string) string {
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		return name[i+1:]
	}
	return name
}

func (f *flow) sinkOf(c string) sinkKind {
	if k, ok := flowSinks[c]; ok {
		return k
	}
	if k, ok := bareSinks[f.lang][c]; ok {
		return k
	}
	if strings.HasPrefix(c, "os.exec") || strings.HasPrefix(c, "os.spawn") || strings.HasPrefix(c, "os.posix_spawn") {
		return runsCommand
	}
	if f.lang == langRb && rubyNamed[lastWord(c)] {
		return runsNamed
	}
	return notSink
}

func (f *flow) isSource(c string) bool {
	if f.ownFiles[c] {
		return false
	}
	if flowSources[c] || bareSources[f.lang][c] || flowSourceEnds[lastWord(c)] {
		return true
	}
	for _, p := range flowSourcePrefixes {
		if strings.HasPrefix(c, p) {
			return true
		}
	}
	return false
}

// exprInfo is what a statement, or a piece of one, holds.
type exprInfo struct {
	from  taint // the worst value that it fetches, decodes or holds
	param bool  // it uses an argument of the function that it is in
	sinks []flowTok
}

type flowTok struct {
	raw, canon string
	start, end int
	kind       sinkKind
}

// scan reads the names of a masked text, which is as long as the text it was made from.
func (f *flow) scan(masked, raw string) exprInfo {
	var info exprInfo
	for _, loc := range f.names().FindAllStringIndex(masked, -1) {
		tok := masked[loc[0]:loc[1]]
		if f.lang == langPHP || f.lang == langPl {
			tok = strings.TrimLeft(tok, "$@%&") // the sigil is no part of the name
		}
		c := f.canon(tok)
		last := lastWord(c)
		calls := callMark.MatchString(masked[loc[1]:])
		if k := f.sinkOf(c); k != notSink {
			info.sinks = append(info.sinks, flowTok{raw: tok, canon: c, start: loc[0], end: loc[1], kind: k})
			continue
		}
		if f.sinkFn[last] && (calls || givenAsCallback(masked, loc[0], loc[1])) {
			info.sinks = append(info.sinks, flowTok{raw: tok, canon: c, start: loc[0], end: loc[1], kind: runsText})
			continue
		}
		switch {
		case f.lang == langJS && keyOfFunction(masked, loc[0], loc[1]): // {fetch: () => null} is a function of the text
		case f.isSource(c) || f.fetchesAddress(c, raw, masked, loc[1]):
			info.from = max(info.from, fromNetwork)
		case flowDecoders[last] || (strings.HasSuffix(c, "codecs.decode")):
			info.from = max(info.from, fromDecode)
		case f.stdin > fromNothing && readsInput(c):
			info.from = max(info.from, f.stdin)
		case calls && f.srcFn[last] > fromNothing:
			info.from = max(info.from, f.srcFn[last])
		case f.srcFile(c) > fromNothing:
			info.from = max(info.from, f.srcFile(c))
		default:
			if t := f.heldBy(tok, c); t > fromNothing {
				info.from = max(info.from, t)
			} else if f.isParam(strings.Split(tok, ".")[0]) || f.paramHeld(tok) {
				info.param = true
			}
		}
	}
	if raw != "" {
		if decodeLit.MatchString(raw) || bufferDecode.MatchString(raw) {
			info.from = max(info.from, fromDecode)
		}
		if f.lang == langRb && rubyURIRead.MatchString(masked) {
			info.from = max(info.from, fromNetwork) // open-uri gives an address a read and an open
		}
	}
	return info
}

// writtenFunction is a colon and the start of a function that is written there.
var writtenFunction = regexp.MustCompile(`^\s*:\s*(?:async\b\s*)?(?:function\b|\([^()]*\)\s*=>)`)

// keyOfFunction reports whether the name at masked[from:to] is the key of an
// object under which a function is written: the name then stands for that
// function and not for the one of the language. A key with any other value is
// not passed over, since {fetch: get} also gives the function another name.
func keyOfFunction(masked string, from, to int) bool {
	before := strings.TrimRight(masked[:from], " \t\n")
	return (strings.HasSuffix(before, "{") || strings.HasSuffix(before, ",")) && writtenFunction.MatchString(masked[to:min(len(masked), to+longReach)])
}

// givenAsCallback reports whether the name at masked[from:to] is an argument
// of a call and is not called there: then(run) hands what the promise holds to run.
func givenAsCallback(masked string, from, to int) bool {
	before := strings.TrimRight(masked[:from], " \t")
	after := strings.TrimLeft(masked[to:], " \t")
	return strings.HasSuffix(before, "(") && strings.HasPrefix(after, ")") && strings.HasSuffix(strings.TrimSpace(before[:len(before)-1]), "then")
}

// fetchesAddress says whether a call opens an address that is written in it:
// file_get_contents("https://...") fetches, file_get_contents("a.txt") does not.
func (f *flow) fetchesAddress(c, raw string, masked string, at int) bool {
	if raw == "" || (!urlOpeners[f.lang][c] && (!f.lwp || f.lang != langPl || !lwpCalls[c])) {
		return false
	}
	if f.lwp && f.lang == langPl {
		return true
	}
	a := callArgs(raw, masked, at)
	if len(a) == 0 {
		return false
	}
	return webAddress(a[0])
}

// webAddress reports whether an expression starts with a string that is an address of the web.
func webAddress(expr string) bool {
	u := strings.ToLower(strings.TrimLeft(strings.TrimSpace(expr), "\"'`"))
	return strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "ftp://")
}

// readsInput says whether a name is the input of the program.
func readsInput(c string) bool {
	return strings.HasPrefix(c, "sys.stdin") || strings.HasPrefix(c, "process.stdin") || strings.HasPrefix(c, "STDIN") || strings.HasPrefix(c, "stdin") ||
		c == "input" || c == "raw_input" || strings.HasPrefix(c, "fileinput.input")
}

// srcFile is the worth of a name that is a file with a download saved in it.
func (f *flow) srcFile(c string) taint {
	if p, ok := f.fileOf(c); ok {
		return f.pathIs(p)
	}
	return fromNothing
}

// paramHeld says whether a name holds what an argument of the function holds.
func (f *flow) paramHeld(tok string) bool {
	name := strings.Join(strings.Fields(tok), "")
	for _, sc := range f.scopes() {
		if f.pvars[sc+name] || f.pvars[sc+strings.Split(name, ".")[0]] {
			return true
		}
	}
	return false
}

// heldBy returns what the name, or a name it starts with, holds. The parts of
// a response that are no code hold nothing.
func (f *flow) heldBy(raw, c string) taint {
	for _, name := range [2]string{strings.Join(strings.Fields(raw), ""), c} {
		parts := strings.Split(name, ".")
		for k := 1; k <= min(len(parts), 4); k++ {
			joined := strings.Join(parts[:k], ".")
			if t := f.localTaint(joined); t > fromNothing {
				if k < len(parts) && flowPlain[parts[k]] {
					return fromNothing
				}
				return t
			}
			for _, sc := range f.scopes() {
				if t := f.vars[sc+joined]; t > fromNothing {
					if k < len(parts) && flowPlain[parts[k]] {
						return fromNothing
					}
					return t
				}
			}
		}
	}
	return fromNothing
}

// maskStrings blanks the inside of the strings of a statement, except what is
// in braces: the parts of a template that are code. A brace in a string hides
// nothing after the string: a string in single or double quotes ends at the
// next quote of its kind, also inside its braces and inside a string in them,
// so that f('{', run(x), '}') is a call of run. Only a template in backticks
// holds templates of its own in its braces.
func maskStrings(s string) string {
	if !strings.ContainsAny(s, "\"'`") {
		return s
	}
	b := []byte(s)
	var q, inner byte // the string that is open, and a string in the braces of it
	depth := 0
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch {
		case q == 0:
			if c == '\'' || c == '"' || c == '`' {
				q = c
			}
		case inner != 0:
			if c == '\\' && i+1 < len(b) {
				b[i], b[i+1] = ' ', ' '
				i++
			} else if c == inner {
				inner = 0
			} else if c == q && q != '`' {
				q, inner, depth = 0, 0, 0 // a string in the braces of a string does not hold its quote: the string ends
			} else {
				b[i] = ' '
			}
		case c == '\\':
			b[i] = ' '
			if i+1 < len(b) {
				i++
				b[i] = ' '
			}
		case c == q && (depth == 0 || q != '`'):
			q, depth = 0, 0 // a quote of its own kind ends a string also after a brace: '{' is a string
		case c == '{':
			depth++
		case c == '}' && depth > 0:
			depth--
		case depth > 0:
			if c == '\'' || c == '"' {
				inner = c
			}
		default:
			b[i] = ' '
		}
	}
	return string(b)
}

func (f *flow) rewrite(s string) string {
	s = unescaped(s)
	named := strings.Contains(s, "require") || strings.Contains(s, "__import__") || strings.Contains(s, "import_module")
	if named || strings.Contains(s, "getattr") || strings.Contains(s, "__dict__") || strings.Contains(s, "modules") || (f.lang == langPy && strings.Contains(s, "vars")) {
		for i := 0; i < 4 && joinLiterals.MatchString(s); i++ { // 'sys' + 'tem' is one name, and so is 'sys' 'tem'
			s = joinLiterals.ReplaceAllString(s, "'$2$3'")
		}
	}
	if named {
		s = rewriteMod.ReplaceAllString(s, "$1")
	}
	if strings.Contains(s, "getattr") {
		s = rewriteAttr.ReplaceAllString(s, "$1.$2")
	}
	if f.stdin > fromNothing && strings.Contains(s, "readFileSync") {
		s = readStdinFile.ReplaceAllString(s, "process.stdin.read(")
	}
	if strings.Contains(s, "modules") {
		s = rewriteMods.ReplaceAllString(s, "$1")
	}
	if strings.Contains(s, "__builtins__") || strings.Contains(s, "__dict__") || strings.Contains(s, "globals") || strings.Contains(s, "locals") || strings.Contains(s, "vars") {
		s = rewriteItem.ReplaceAllString(s, "$1")
	}
	return f.rewriteIndirect(s)
}

// code reads a statement of a program in a language that is not a shell.
func (f *flow) code(s flowStmt, _ flowLang) {
	text := f.rewrite(s.text)
	f.at = s
	f.at.last = max(s.last, s.line)
	if f.lang == langJS {
		if at := closesFirst.FindStringIndex(text); at != nil && jsDeclares.MatchString(text[at[1]:]) {
			text = text[at[1]:] // } const r = eval: the brace is the end of what stands before
		}
	}
	if f.lang == langPy {
		if m := lambdaDef.FindStringSubmatch(text); m != nil {
			text = "def " + m[1] + "(" + m[2] + "): " + m[3] // run = lambda c: os.system(c) is a function of one statement
		}
	}
	text = f.runCommandStrings(s, text)
	for len(f.defs) > 0 && s.indent <= f.top().indent {
		f.defs = f.defs[:len(f.defs)-1]
	}
	if d := f.defOf(text, s.indent, s.line); d != nil {
		if f.lang == langJS {
			f.afterFunction(text[d.end:], strings.HasSuffix(strings.TrimSpace(text[:d.end]), "{"))
		}
		f.defs, text = append(f.defs, d.def), strings.TrimSpace(text[d.end:])
		if text == "" || text == "{" {
			return
		}
	}
	if f.imports(text) {
		return
	}
	if f.destructured(text) {
		return
	}
	targets, expr, is := splitAssign(text)
	if f.lang != langJS { // the $ of PHP, Perl and PowerShell is no part of the name; in JavaScript $ and $x are names
		for i, t := range targets {
			targets[i] = strings.TrimPrefix(t, "$")
		}
	}
	masked := f.mask(expr)
	info := f.scan(masked, expr)
	f.readsFile = len(f.paths) > 0 && (strings.Contains(masked, wordOpen) || strings.Contains(masked, "read"))
	f.readsFrom = fromNothing
	if f.readsFile {
		f.readsFrom = f.pathIn(expr, masked)
	}
	if d := f.top(); d != nil && strings.HasPrefix(strings.TrimSpace(expr), "return") && info.from > fromNothing && (f.lang != langPy || !returnsTruth(masked)) {
		if f.srcFn[d.name] < info.from {
			f.srcFn[d.name], f.changed = info.from, true
		}
	}
	if d := f.top(); d != nil && strings.HasPrefix(strings.TrimSpace(expr), "return ") {
		if name := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(expr), "return")); bareName.MatchString(name) {
			if t := f.pathIs("id:" + name); t > f.pathRet[d.name] {
				f.pathRet[d.name], f.changed = t, true
			}
		}
	}
	f.noteText(text, targets, expr, is)
	if is && len(targets) == 1 {
		if ws, more := f.lists[f.key(targets[0])]; more && listGrows.MatchString(text) {
			if len(ws) < maxListWords { // cmd += [a, b] puts words after the program
				f.lists[f.key(targets[0])] = append(slices.Clone(ws), listParts(expr)...)
			} else {
				delete(f.lists, f.key(targets[0]))
			}
		} else if ws, ok := listWords(expr); ok {
			f.lists[f.key(targets[0])] = ws
		} else {
			delete(f.lists, f.key(targets[0]))
		}
	}
	if m := listHead.FindStringSubmatch(strings.TrimSpace(expr)); m != nil {
		// The program of a list is set again: the name no longer stands for the list it was made with, and holds what is put in.
		delete(f.lists, f.key(m[1]))
		f.taintVar(m[1], info.from)
		if info.param && f.top() != nil {
			f.pvars[f.key(m[1])] = true
		}
	}
	taintName := f.taintSet
	if f.lang == langJS && jsDeclares.MatchString(text) {
		taintName = f.taintLocal
	}
	long := len(expr) > longStatement // minified code: names far apart are unrelated
	f.saves(targets, expr, masked, info)
	if !long {
		made := info.from > fromNothing && hasTopLiteral(expr) // a text made around the value
		for _, t := range targets {
			taintName(t, info.from)
			if made {
				f.mixed[f.key(t)] = f.commandSkeleton(expr)
			}
			if info.param && f.top() != nil {
				f.pvars[f.key(t)] = true
			}
		}
		if info.from > fromNothing {
			f.callbackParams(masked)
			f.markInner(expr, masked, info.from)
		}
	} else if len(masked) == len(expr) {
		f.markLong(targets, expr, masked, info.from)
	} else {
		for _, t := range targets {
			f.taintVar(t, info.from) // a statement that cannot be cut by its values marks its names by all that it holds
		}
	}
	if is && len(targets) == 1 {
		f.aliasOf(targets[0], strings.TrimSpace(expr), f.lang == langJS && jsDeclares.MatchString(text))
	}
	budget := longBudget * len(masked) // how much of a long statement is read again, in all the windows of its sinks
	f.cutBudget = longBudget * len(masked)
	for _, k := range info.sinks {
		near := info
		// The window of a sink runs to the end of its call and as far as the
		// sink looks around. When the budget is spent the sink is not read in a
		// window: it is judged by all that the statement holds, so that a
		// statement that is padded with sinks cannot hide the one that runs.
		if long && budget > 0 {
			lo, hi := max(0, k.start-longReach), min(len(masked), k.end+longReach)
			hi = max(hi, callEnd(expr, masked, k.end))
			budget -= hi - lo
			near = f.scan(masked[lo:hi], expr[lo:hi])
		}
		from, param := f.runs(k, expr, masked, near)
		switch {
		case from > fromNothing:
			f.hitAs(s, from, false)
			if f.buildsShell(k, expr, masked) {
				f.markBuilt(s)
			}
		case param && f.top() != nil && !f.sinkFn[f.top().name]:
			f.sinkFn[f.top().name], f.changed = true, true
		}
	}
	f.feedsInterpreter(s, targets, expr, masked, info)
	f.feedsPipe(s, targets, expr, masked, info)
	f.makesExecutable(s, expr, masked)
	f.literals(s, expr, info)
	for _, k := range info.sinks {
		if a := callArgs(expr, masked, k.end); len(f.paths) > 0 && len(a) > 0 && (shellSinks[k.canon] || k.kind == runsCommand) {
			// a command that is built around the name of a file: os.system(f"python3 {path}")
			if t := f.pathIn(a[0], f.mask(a[0])); t > fromNothing && interpretsFetched(f.commandSkeleton(a[0])) {
				f.hitAs(s, t, false)
			}
		}
		if a := callArgs(expr, masked, k.end); len(a) > 0 && isLiteral(strings.TrimSpace(a[0])) && (shellSinks[k.canon] || k.kind == runsCommand) && len(f.paths) > 0 {
			f.shell(flowStmt{text: scriptOf(a[0]), line: s.line, indent: s.indent}, langSh) // a command that names a file
		}
		if a := callArgs(expr, masked, k.end); len(a) > 0 && bareName.MatchString(strings.TrimSpace(a[0])) {
			for _, sc := range f.scopes() { // a command that is kept in a name, and run
				// the name is kept without the $ that PHP and Perl write before it
				if lit, ok := f.lits[sc+strings.TrimPrefix(strings.TrimSpace(a[0]), "$")]; ok && (strings.Contains(lit, " ") || len(f.paths) > 0) {
					f.shell(flowStmt{text: shellLines(lit), line: s.line, indent: s.indent}, langSh)
					break
				}
			}
		}
	}
}

var (
	truthJoins = regexp.MustCompile(`\b(?:and|or)\b`)
	comparison = regexp.MustCompile(`==|!=|<=?|>=?|\b(?:in|is)\b`)
	// otherValue is a word or a sign that makes the value of an expression something else than that of its comparison.
	otherValue = regexp.MustCompile(`\b(?:if|else|lambda|for|yield|await)\b|:=|<<|>>|,|->`)
)

// returnsTruth reports whether a return statement of Python, with its strings
// masked, gives back True or False and nothing of the values it looks at: each
// value that and and or join is a comparison or a negation. "a == b and c" gives
// back c, so one that is neither makes it false.
func returnsTruth(masked string) bool {
	e := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(masked), "return"))
	for strings.HasPrefix(e, "(") && bracketEnd(e, 0) == len(e) {
		e = strings.TrimSpace(e[1 : len(e)-1])
	}
	outer := []byte(e) // e with what is in brackets blanked
	depth := 0
	for i, c := range outer {
		if c == ')' || c == ']' || c == '}' {
			depth--
		}
		if depth > 0 {
			outer[i] = ' '
		}
		if c == '(' || c == '[' || c == '{' {
			depth++
		}
	}
	if depth != 0 || otherValue.Match(outer) {
		return false
	}
	for _, part := range truthJoins.Split(string(outer), -1) {
		if part = strings.TrimSpace(part); !strings.HasPrefix(part, "not ") && !comparison.MatchString(part) {
			return false
		}
	}
	return true
}

// markLong marks the names of an assignment that is longer than a long statement. The name is marked by the whole
// of its own value, whatever its length and whatever it holds: code = pad + requests.get(U).text + pad and
// const x = [pad, (() => 1)(), await fetch(U), pad].join("") hold a download. The value of the name ends where the
// statement sets its next name, at a comma outside brackets (const a = pad, y = await fetch(U)): a name of a bundle,
// whose statement is a list of many values, is marked only by the value that it is set to. Any other value after a
// comma belongs to the name, as the next item of a tuple does. The names of a tuple (a, x = pad, requests.get(U).text)
// are each marked by all the values, since any value may be any name's.
func (f *flow) markLong(targets []string, expr, masked string, all taint) {
	if len(targets) == 1 {
		end, at := len(expr), 0
		for _, part := range splitTop(masked) {
			if at > 0 && nextName.MatchString(part) {
				end = at - 1
				break
			}
			at += len(part) + 1
		}
		all = f.scan(masked[:end], expr[:end]).from
	}
	for _, t := range targets {
		f.taintVar(t, all)
	}
	f.markInner(expr, masked, all)
}

// afterFunction marks the names that a statement sets after a function that it holds in a name, outside that
// function: const f = (a) => a, y = await fetch(U). The function ends at the bracket that closes its body, or, when
// its body is one value, at the comma after that value.
func (f *flow) afterFunction(rest string, block bool) {
	masked := f.mask(rest)
	if len(masked) != len(rest) || !strings.Contains(masked, ",") {
		return
	}
	at := valueEnd(masked, 0)
	if block {
		at = bracketEnd("{"+masked, 0) - 1
	}
	if tail := strings.TrimLeft(masked[at:], " \t"); !strings.HasPrefix(tail, ",") {
		return
	}
	at += strings.IndexByte(masked[at:], ',') + 1
	if all := f.scan(masked[at:], rest[at:]).from; all > fromNothing {
		f.markInner(rest[at:], masked[at:], all)
	}
}

// markInner marks the names that a statement sets besides the names it starts with: the next name of a statement
// (const a = 1, y = await fetch(U)), a name set on the way (x = y = fetch(U), run((y = fetch(U))), a name set in a
// condition (if (y := requests.get(U).text)). In a statement that is not long each is marked by all that the
// statement holds. In a long statement each is marked by its own value, which ends at the comma, the semicolon or the
// bracket that closes around it; when the budget of the statement is spent, as by names set one inside the other, the
// rest are marked by all that the statement holds. In Python a name before = inside brackets is the name of an
// argument, and is not read.
func (f *flow) markInner(expr, masked string, all taint) {
	if !strings.Contains(masked, "=") {
		return
	}
	names, depth := innerName, 0
	if f.lang == langPy {
		names = innerNamePy
	}
	budget := longBudget * len(masked)
	prev := 0
	for _, m := range names.FindAllStringSubmatchIndex(masked, -1) {
		name, from := masked[m[2]:m[3]], all
		if f.lang != langJS {
			name = strings.TrimPrefix(name, "$")
		}
		if f.lang == langPy && masked[m[4]] != ':' {
			for _, c := range []byte(masked[prev:m[2]]) {
				switch c {
				case '(', '[', '{':
					depth++
				case ')', ']', '}':
					depth = max(0, depth-1)
				}
			}
			if prev = m[2]; depth > 0 {
				continue // run(cmd, input=requests.get(U).text) names an argument
			}
		}
		if len(masked) > longStatement && budget > 0 {
			end := valueEnd(masked, m[5])
			budget -= end - m[5]
			from = f.scan(masked[m[5]:end], expr[m[5]:end]).from
		}
		f.taintVar(name, from)
	}
}

var (
	// nextName is the name that a value of a statement sets when it is an assignment of its own: the y of a = 1, y = 2.
	nextName = regexp.MustCompile(`^\s*\$?[A-Za-z_$][\w$]*\s*=(?:[^=>~]|$)`)
	// innerName is a name that is set inside a statement, and the sign that sets it.
	innerName = regexp.MustCompile(`(?:^|[(,;{\s])(\$?[A-Za-z_$][\w$]*)\s*((?:[-+.]|\|\||\?\?)?=)(?:[^=>~]|$)`)
	// innerNamePy is the same in Python, where a name is set inside brackets only by :=.
	innerNamePy = regexp.MustCompile(`(?:^|[(,;\s])([A-Za-z_]\w*)\s*(:=|=)(?:[^=~]|$)`)
)

// valueEnd is the end of the value that starts at s[at]: the comma or the semicolon outside its brackets, or the
// bracket that closes around it.
func valueEnd(s string, at int) int {
	depth := 0
	for i := at; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth < 0 {
				return i
			}
		case ',', ';':
			if depth == 0 {
				return i
			}
		}
	}
	return len(s)
}

const (
	longStatement = 1200 // a statement of this size is read by the sink, a window around it
	longReach     = 400
	longBudget    = 64 // windows of the sinks of a long statement are read, in all, this many times its size
)

// runs says what a sink runs: the worst value that it is given.
func (f *flow) runs(k flowTok, expr, masked string, info exprInfo) (from taint, param bool) {
	if from, param, ok := f.runsOwn(k, expr, masked, info); ok {
		return from, param
	}
	args, end, cut := callArgsEnd(expr, masked, k.end)
	switch k.kind {
	case runsFirst, runsNamed, runsPattern:
		return fromNothing, false
	case runsText:
		if f.lang == langPl && k.canon == wordEval && strings.HasPrefix(strings.TrimLeft(masked[k.end:], " \t"), "{") {
			return fromNothing, false // eval { ... } catches the errors of a block, and runs no text
		}
		info.from = max(info.from, f.readsFrom)
		return info.from, info.param
	case runsFile:
		if p := f.pathIn(strings.Join(args, ","), maskStrings(strings.Join(args, ","))); p > fromNothing {
			return p, false
		}
		return info.from, info.param
	}
	args = programArgs(k.canon, args)
	words := f.commandWordsOf(args)
	if loc := callMark.FindStringIndex(masked[k.end:]); loc != nil && (info.from > fromNothing || info.param) {
		// A call that is not read to its end may hold what makes it a shell, or
		// the value that is run, after what is read: with a value in it, it runs,
		// unless the program is known from what is read and is no shell, and the
		// call asks for no shell as far as it goes.
		start := k.end + loc[1]
		if cut {
			if end = f.followCut(masked, start-1); end < 0 {
				return info.from, info.param // too much of the statement is in calls that are cut
			}
		}
		known := len(args) > 0 && startsWithWord(args[0])
		if exe := f.executableOf(expr[start:end], masked[start:end]); exe != "" && len(words) > 0 && listFirst(args[0]) {
			words, known = append([]string{exe}, words[1:]...), true // the program is the one that executable= names, and the list is its arguments
		}
		if (cut && f.cutRuns(words, known, masked[start:end])) || shellFlagged(args) {
			return info.from, info.param
		}
	}
	return f.commandRuns(words, info)
}

// followCut is where a call that is longer than is read ends. It is -1 when
// the statement has spent what it may read of such calls.
func (f *flow) followCut(masked string, open int) int {
	if f.cutBudget <= 0 {
		return -1
	}
	end := min(bracketEnd(masked, open), len(masked))
	f.cutBudget -= end - open
	return end
}

// executableOf is the value of the executable= option of a call, which names
// the program that runs in place of the first word of the list. A name that
// holds a string is read as the string.
func (f *flow) executableOf(raw, masked string) string {
	loc := executableFlag.FindStringIndex(masked)
	if loc == nil {
		return ""
	}
	depth, end := 0, len(masked)
scan:
	for i := loc[1]; i < len(masked); i++ {
		switch masked[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth < 0 {
				end = i
				break scan
			}
		case ',':
			if depth == 0 {
				end = i
				break scan
			}
		}
	}
	v := strings.TrimSpace(raw[loc[1]:end])
	if v == "None" || v == "" {
		return ""
	}
	if bareName.MatchString(v) {
		for _, sc := range f.scopes() {
			if lit, ok := f.lits[sc+v]; ok {
				return lit
			}
		}
	}
	return v
}

// listFirst reports whether the first argument of a call is a list or a tuple
// of words, the first of which is the name that the program is given.
func listFirst(first string) bool {
	t := strings.TrimSpace(first)
	return strings.HasPrefix(t, "[") || strings.HasPrefix(t, "(")
}

// programArgs is the arguments of a call that starts a program, as the program
// and the words after it: os.spawn takes a mode first, and os.exec and os.spawn
// repeat the name of the program as the first word of the list or the first of
// the words after the program.
func programArgs(canon string, args []string) []string {
	name, ok := strings.CutPrefix(canon, "os.")
	if !ok || len(args) == 0 {
		return args
	}
	if rest, spawn := strings.CutPrefix(name, "spawn"); spawn {
		name, args = rest, args[1:]
	} else if name == "posix_spawn" || name == "posix_spawnp" {
		name = "v"
	} else {
		name = strings.TrimPrefix(name, "exec")
	}
	if len(args) < 2 || name == "" {
		return args
	}
	if strings.HasPrefix(name, "l") { // the words come one by one
		words := args[2:]
		if strings.HasSuffix(name, "e") && len(words) > 0 { // the last is the environment
			words = words[:len(words)-1]
		}
		return []string{args[0], "[" + strings.Join(words, ",") + "]"}
	}
	list := splitTop(strings.Trim(strings.TrimSpace(args[1]), "[]()"))
	if len(list) < 2 {
		return args[:1]
	}
	return append([]string{args[0], "[" + strings.Join(list[1:], ",") + "]"}, args[2:]...)
}

// cutRuns says whether a call that is longer than is read runs a value that it
// holds after what is read. A call that is no shell, and starts a program that
// does not take its script from its arguments, runs nothing of the value. That
// is the case of a report that is made around a fetched text and handed to a
// tool as an argument: gh issue create --body, with the text in 4 KB.
func (f *flow) cutRuns(words []string, known bool, call string) bool {
	i := programIndex(words)
	// The program is known when its word is a string or a list that is read
	// as far as the word after it.
	if i+1 >= len(words) || !known {
		return true
	}
	if interpreter(unquote(strings.TrimSpace(words[i]))) && !f.fileOfInterpreter(words[i+1:]) {
		return true // a script is in the text that is not read, or in the one that is
	}
	return shellFlagged([]string{call})
}

// startsWithWord reports whether the first argument of a call starts with a
// string or a list of strings: the word that it starts with is the program.
func startsWithWord(first string) bool {
	t := strings.TrimLeft(strings.TrimSpace(first), "[( \t\n")
	t = strings.TrimLeft(t, "fFbBrRuU$")
	return t != "" && (t[0] == '"' || t[0] == '\'' || t[0] == '`')
}

// fileOfInterpreter reports whether the words after an interpreter name a file
// before any option that takes a script: python3 tool.py --body text.
func (f *flow) fileOfInterpreter(words []string) bool {
	for _, w := range words {
		w = unquote(strings.TrimSpace(w))
		switch {
		case scriptFlag[strings.ToLower(w)]:
			return false
		case !strings.HasPrefix(w, "-"):
			return w != ""
		}
	}
	return false
}

// shellSinks run a string as a command of a shell.
var shellSinks = map[string]bool{"os.system": true, "os.popen": true, "commands.getoutput": true, "subprocess.getoutput": true, "child_process.exec": true,
	"child_process.execSync": true, "asyncio.create_subprocess_shell": true, shellString: true}

// shellFlagged says whether the arguments of a call ask for a shell. The text
// of a string is not read: a report that says "never use shell=True" asks for no shell.
func shellFlagged(args []string) bool {
	for _, a := range args {
		if shellFlag.MatchString(maskStrings(a)) {
			return true
		}
	}
	return false
}

// buildsShell reports a shell command that is made around a value: the sink
// runs a string, and the value is a part of it and not all of it.
func (f *flow) buildsShell(k flowTok, expr, masked string) bool {
	args, _, cut := callArgsEnd(expr, masked, k.end)
	if len(args) == 0 || cut { // what is not read may run the value
		return false
	}
	if !shellSinks[k.canon] && (!strings.HasPrefix(k.canon, "subprocess.") || flowSinks[k.canon] != runsCommand || !shellFlagged(args)) {
		return false
	}
	first := strings.TrimSpace(args[0])
	cmd := ""
	switch {
	case hasTopLiteral(first):
		if !f.holds(first) { // the value is in the command, and not in another argument
			return false
		}
		cmd = f.commandSkeleton(first)
	case bareName.MatchString(first):
		cmd = f.mixedCommand(first)
	}
	// A command with no fetched value in it names a file that a download is saved in, and runs it.
	return strings.ContainsRune(cmd, valueFetched) && !shellRunsText.MatchString(cmd) && !fetchedCommand(cmd)
}

var (
	// feedCall is a call that writes to a process: p.communicate(x), p.stdin.write(x).
	feedCall = regexp.MustCompile(`([A-Za-z_$][\w$]*)\s*\.\s*(?:communicate|stdin\s*\.\s*(?:write|end|writelines|communicate))`)
	// inputOption is the input that a call hands to the process it starts.
	inputOption = regexp.MustCompile(`(?:^|[{,\s])input\s*[:=]\s*`)
)

// feedsInterpreter reads a shell or another interpreter that is started with
// no script and runs what is written to its input: the value that is given as
// input= or that is written to the process that a name holds.
func (f *flow) feedsInterpreter(s flowStmt, targets []string, expr, masked string, info exprInfo) {
	for _, k := range info.sinks {
		if k.kind != runsCommand {
			continue
		}
		args := callArgs(expr, masked, k.end)
		if len(args) == 0 || !readsOwnInput(commandWords(args)) {
			continue
		}
		for _, a := range args[1:] {
			ma := f.mask(a)
			if loc := inputOption.FindStringIndex(ma); loc != nil {
				if t := f.scan(ma[loc[1]:], a[loc[1]:]).from; t > fromNothing {
					f.hitAs(s, t, false)
				}
			}
		}
		if len(targets) == 1 && f.key(targets[0]) != "" && !f.feeds[f.key(targets[0])] {
			f.feeds[f.key(targets[0])], f.changed = true, true
		}
	}
	if len(f.feeds) == 0 {
		return
	}
	for _, m := range feedCall.FindAllStringSubmatchIndex(masked, -1) {
		name := masked[m[2]:m[3]]
		if !f.feedsHeld(name) || !callMark.MatchString(masked[m[1]:]) {
			continue
		}
		for _, a := range callArgs(expr, masked, m[1]) {
			if loc := inputOption.FindStringIndex(f.mask(a)); loc != nil {
				a = a[loc[1]:]
			}
			if t := f.scan(f.mask(a), a).from; t > fromNothing {
				f.hitAs(s, t, false)
			}
		}
	}
}

func (f *flow) feedsHeld(name string) bool {
	for _, sc := range f.scopes() {
		if f.feeds[sc+name] {
			return true
		}
	}
	return false
}

// readsOwnInput says whether a command is an interpreter that has no script
// and no file to read, so that it reads its script on its input.
func readsOwnInput(words []string) bool {
	i := programIndex(words)
	if i >= len(words) || !interpreter(unquote(strings.TrimSpace(words[i]))) {
		return false
	}
	for _, w := range words[i+1:] {
		w = unquote(strings.TrimSpace(w))
		if scriptFlag[strings.ToLower(w)] || (!strings.HasPrefix(w, "-") && w != "") || strings.HasPrefix(w, "--") && w != "--" {
			return false
		}
	}
	return true
}

// shellRunsText matches the words of a command that start a program and give
// it a text as its script: the value in such a command is run, and not only a part of a command.
var shellRunsText = regexp.MustCompile(`(?i)\|\s*(?:sudo\s+)?(?:(?:ba|z|da|k)?sh|python[0-9.]*|node|perl|ruby|php)\b|\b(?:(?:ba|z|da|k)?sh|python[0-9.]*|node|perl|ruby|php|pwsh|powershell)\s+-\w*[ce]\b|\b(?:eval|source|iex|xargs)\b`)

// markBuilt notes that the value that a statement runs is a part of a command.
func (f *flow) markBuilt(s flowStmt) {
	if h, ok := f.hits[s.line]; ok && !h.made {
		h.built = true
		f.hits[s.line] = h
	}
}

// hasTopLiteral reports whether a string is written in an expression
// outside of its brackets: a text that a value is put in, as in "a " + x and f"{x}".
func hasTopLiteral(s string) bool {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth = max(0, depth-1)
		case '"', '\'', '`':
			if depth == 0 {
				return true
			}
			for i++; i < len(s) && s[i] != c; i++ {
				if s[i] == '\\' {
					i++
				}
			}
		}
	}
	return false
}

// commandWords is the command that a call gives to a program: the words of a
// list, of a string, or the name of a value.
// lambdaDef is a name set to a lambda: its name, its parameters and its body.
var lambdaDef = regexp.MustCompile(`^([A-Za-z_]\w*)\s*=\s*lambda\s*([^:]*):\s*(.+)$`)

// listHead is a statement that puts something at the head of a list: name.insert(0, x). (name[0] = x is an assignment to name.)
var listHead = regexp.MustCompile(`^([A-Za-z_]\w*)\s*\.insert\(\s*0\s*,`)

// commandWordsOf is commandWords, with a name that holds a list read as the list.
func (f *flow) commandWordsOf(args []string) []string {
	if len(args) > 0 && bareName.MatchString(strings.TrimSpace(args[0])) {
		for _, sc := range f.scopes() {
			if ws, ok := f.lists[sc+strings.TrimSpace(args[0])]; ok {
				return ws
			}
		}
	}
	if len(args) > 0 {
		// cmd + [a, b], where cmd is a list: the program is the one that the list starts with
		if m := listPlus.FindStringSubmatch(strings.TrimSpace(args[0])); m != nil {
			for _, sc := range f.scopes() {
				if ws, ok := f.lists[sc+m[1]]; ok {
					return append(slices.Clone(ws), listParts(m[2])...)
				}
			}
		}
	}
	return commandWords(args)
}

// closesFirst are the brackets that a line closes before it sets a name.
var closesFirst = regexp.MustCompile(`^[}\s;]*}[\s;]*`)

// maxListWords is how many words of a list that grows are kept.
const maxListWords = 64

var (
	listGrows = regexp.MustCompile(`^[A-Za-z_]\w*\s*\+=`)
	listPlus  = regexp.MustCompile(`^([A-Za-z_]\w*)\s*\+\s*(\[.*)$`)
)

// listParts are the words that an expression adds to a list: the items of a
// list that is written out, or the expression as one word.
func listParts(expr string) []string {
	e := strings.TrimSpace(expr)
	if strings.HasPrefix(e, "[") {
		if end := bracketEnd(maskStrings(e), 0); end == len(e) && end > 1 {
			return splitTop(e[1 : end-1])
		}
	}
	return []string{e}
}

// listWords reads an expression that is a list, or lists joined with +, as the
// words of a command: the elements of the first list, and the rest of the
// expression as one word, which is what holds a value that is given to the
// program ("['tool'] + [str(a) for a in args]" is the program 'tool' and a word
// that holds the arguments).
func listWords(expr string) ([]string, bool) {
	e := strings.TrimSpace(expr)
	if !strings.HasPrefix(e, "[") {
		return nil, false
	}
	end := bracketEnd(maskStrings(e), 0)
	if end <= 1 || end > len(e) {
		return nil, false
	}
	words := splitTop(e[1 : end-1])
	if len(words) == 0 || !isLiteral(strings.TrimSpace(words[0])) {
		return nil, false
	}
	if rest := strings.TrimSpace(e[end:]); rest != "" {
		if !strings.HasPrefix(rest, "+") {
			return nil, false
		}
		words = append(words, strings.TrimSpace(rest[1:]))
	}
	return words, true
}

func commandWords(args []string) []string {
	if len(args) == 0 {
		return nil
	}
	first := strings.TrimSpace(args[0])
	var words []string
	switch {
	case strings.HasPrefix(first, "[") || strings.HasPrefix(first, "("):
		words = splitTop(strings.Trim(first, "[]()"))
	case isLiteral(first):
		words = strings.Fields(unquote(first))
	default:
		words = []string{first}
	}
	if len(args) > 1 && strings.HasPrefix(strings.TrimSpace(args[1]), "[") { // spawn("sh", ["-c", x])
		words = append(words, splitTop(strings.Trim(strings.TrimSpace(args[1]), "[]"))...)
	}
	return words
}

// commandRuns says whether a command, which is a list of words, runs a
// value that it is given: it is the value, a program that is given the value
// as its script, or a file that holds one.
func (f *flow) commandRuns(words []string, _ exprInfo) (from taint, param bool) {
	i := programIndex(words)
	if i >= len(words) {
		return fromNothing, false
	}
	judge := func(w string) (taint, bool) {
		in := f.scan(f.mask(w), w)
		t := max(in.from, f.pathIn(w, f.mask(w)))
		return t, in.param
	}
	if t, p := judge(words[i]); t > fromNothing || p {
		return t, p
	}
	if !interpreter(unquote(strings.TrimSpace(words[i]))) {
		return fromNothing, false
	}
	for j := i + 1; j < len(words); j++ {
		w := strings.TrimSpace(words[j])
		if strings.HasPrefix(unquote(w), "-") {
			if scriptFlag[strings.ToLower(unquote(w))] {
				return judge(strings.Join(words[j+1:], " "))
			}
			continue
		}
		return judge(w)
	}
	return fromNothing, false
}

// wrapperWord are the commands that start another one.
var wrapperWord = map[string]bool{wordSudo: true, "env": true, "nohup": true, "time": true, wordCommand: true, wordExec: true, "setsid": true, "nice": true, "doas": true, "stdbuf": true,
	"timeout": true, wordXargs: true, "busybox": true, "toybox": true, "ionice": true, "gtimeout": true, "gnice": true, "unbuffer": true, "fakeroot": true, "caffeinate": true,
	"torsocks": true, "torify": true, "proxychains": true, "proxychains4": true, "chronic": true, "rlwrap": true, "winpty": true, "pkexec": true, "flock": true, "chroot": true,
	"taskset": true, "arch": true, "strace": true}

// wrapperTakes are the wrappers that take one word before the command: the
// time that timeout waits, the file that flock locks, the directory of
// chroot, the mask of taskset.
var wrapperTakes = map[string]bool{"timeout": true, "gtimeout": true, "flock": true, "chroot": true, "taskset": true}

// wrapperFlags are the options of a wrapper that take the word after them.
var wrapperFlags = map[string]map[string]bool{
	"timeout":      {"-s": true, "-k": true, "--signal": true, "--kill-after": true},
	"gtimeout":     {"-s": true, "-k": true, "--signal": true, "--kill-after": true},
	"nice":         {"-n": true, "--adjustment": true},
	"gnice":        {"-n": true, "--adjustment": true},
	"caffeinate":   {"-t": true, "-w": true},
	"pkexec":       {"--user": true},
	"flock":        {"-w": true, "--timeout": true, "-E": true, "--conflict-exit-code": true},
	"chroot":       {"--userspec": true, "--groups": true},
	"taskset":      {"-p": true},
	"arch":         {"-e": true, "-d": true},
	"strace":       {"-o": true, "-e": true, "-p": true, "-s": true, "-u": true, "-E": true, "-P": true},
	"proxychains":  {"-f": true},
	"proxychains4": {"-f": true},
	"ionice":       {"-c": true, "-n": true, "-p": true, "--class": true, "--classdata": true},
	"parallel":     {"-j": true, "--jobs": true, "-S": true, "--sshlogin": true, "-a": true, "--arg-file": true, "--colsep": true, "-N": true, "-n": true, "-L": true, "--delay": true, "--timeout": true, "--joblog": true, "--results": true, "-I": true},
	wordXargs:      {"-n": true, "-I": true, "-P": true, "-L": true, "-s": true, "-d": true, "-E": true, "-a": true},
	"env":          {"-u": true, "-C": true, "-S": true, "-P": true, "--unset": true, "--chdir": true},
	wordSudo: {"-u": true, "-g": true, "-h": true, "-p": true, "-C": true, "-D": true, "-R": true, "-T": true, "-U": true, "-a": true, "-r": true, "-t": true,
		"--user": true, "--group": true, "--host": true, "--prompt": true, "--close-from": true, "--chdir": true, "--chroot": true, "--role": true, "--type": true,
		"--other-user": true, "--auth-type": true, "--login-class": true, "--command-timeout": true},
	"doas":   {"-u": true, "-C": true, "-a": true},
	wordExec: {"-a": true},
	"time":   {"-f": true, "-o": true, "--format": true, "--output": true},
	"stdbuf": {"-i": true, "-o": true, "-e": true},
}

// programIndex is where the program of a command is in its words: after the
// wrappers, the path that a wrapper is called by, its options, the words that
// set a variable, and the time that timeout is given.
func programIndex(words []string) int {
	i := 0
	for i < len(words) {
		name := path.Base(unquote(strings.TrimSpace(words[i])))
		if !wrapperWord[name] {
			break
		}
		i = wrapperEnd(words, i+1, name)
	}
	return min(i, len(words))
}

// wrapperEnd is where the words of the wrapper name end that start at i: its
// options, the words that set a variable, and the time that timeout is given.
// It is the one reading of a wrapper, for a command in code and in a shell.
func wrapperEnd(words []string, i int, name string) int {
	for i < len(words) {
		o := unquote(strings.TrimSpace(words[i]))
		if o == "--" {
			i++
			break
		}
		if strings.HasPrefix(o, "-") && o != "-" {
			// a cluster of short flags takes a value when its last one does: sudo -iu root
			last := o
			if len(o) > 2 && o[1] != '-' {
				last = "-" + o[len(o)-1:]
			}
			i += 1 + b2i(wrapperFlags[name][o] || wrapperFlags[name][last])
		} else if assignWord.MatchString(o) {
			i++
		} else {
			break
		}
	}
	if wrapperTakes[name] && i < len(words) {
		i++ // the time that it waits
	}
	return i
}

// scriptFlag are the options after which a program takes its script.
var scriptFlag = map[string]bool{"-c": true, "-e": true, "-r": true, "-command": true, "-encodedcommand": true, "-enc": true, "-ec": true, "-eval": true, "-p": true, "--eval": true, "--command": true}

// interpreterName is a program that runs a script, by its name with a version (python3.12, perl5.36, node18) or with
// .exe, in any case (a disk of macOS or Windows finds /bin/BASH and PowerShell.EXE).
var interpreterName = regexp.MustCompile(`(?i)^(?:(?:(?:ba|z|da|k|c|tc|fi|a|mk|hu|ya)?sh|python[0-9.]*w?|perl[0-9.]*|ruby[0-9.]*|node(?:js)?[0-9]*|deno|bun|php[0-9.]*|pwsh(?:-preview)?|powershell|lua(?:jit)?[0-9.]*|osascript|cmd|tclsh[0-9.]*|wish[0-9.]*|expect|rscript|julia|irb|pry|ghci|jshell|groovysh|groovy|guile|racket|sbcl|clisp|octave|gnuplot|scala|elixir|swift|qjs|gjs)(?:\.exe)?|source|\.|eval|sys\.executable|process\.(?:execPath|argv0))$`)

func interpreter(w string) bool { return interpreterName.MatchString(winBase(w)) }

// pathIn says whether a text names a file that holds a download or a decoded
// value, by a string or by a name.
func (f *flow) pathIn(raw, masked string) taint {
	if len(f.paths) == 0 {
		return fromNothing
	}
	var worst taint
	for _, l := range flowLiteral.FindAllString(raw, -1) {
		if t := f.pathIs("lit:" + path.Base(unquote(l))); t > worst {
			worst = t
		}
	}
	for _, loc := range f.names().FindAllStringIndex(masked, -1) {
		if t := f.pathIs("id:" + strings.Join(strings.Fields(masked[loc[0]:loc[1]]), "")); t > worst {
			worst = t
		}
	}
	return worst
}

// pathKey names a file as a statement gives it: a string by its last part, a
// name by itself.
func pathKey(arg string) string {
	arg = strings.TrimSpace(arg)
	switch {
	case arg == "":
		return ""
	case isLiteral(arg):
		if u := unquote(arg); u != "" && !strings.ContainsAny(u, "{}$") {
			return "lit:" + path.Base(u)
		}
		return ""
	case bareName.MatchString(arg):
		return "id:" + strings.Join(strings.Fields(arg), "")
	}
	return ""
}

// placedFile is the name of the file that an expression of Python gives the path of: Path("a.py"), folder / "a.py",
// os.path.join(folder, "a.py"). It is "" for any other expression.
func placedFile(expr string) string {
	expr = strings.TrimSpace(expr)
	m := holdsPath.FindStringSubmatch(expr)
	if m == nil {
		m = joinsPath.FindStringSubmatch(expr)
	}
	if m == nil {
		return ""
	}
	if name := path.Base(m[1]); name != "." && name != "/" {
		return name
	}
	return ""
}

// saves notes the files that a statement fills with a download or a decoded
// value, and the names that hold a file that is open to write.
func (f *flow) saves(targets []string, expr, masked string, info exprInfo) {
	var opened []string // the files that the statement opens to write
	for _, m := range writeCall.FindAllStringSubmatch(expr, -1) {
		opened = append(opened, pathKey(m[1]+m[2]))
	}
	if f.lang == langPy {
		if name := placedFile(expr); name != "" {
			for _, t := range targets {
				if f.placed[f.key(t)] != name {
					f.placed[f.key(t)], f.changed = name, true
				}
			}
		}
		for _, m := range pathlibOpen.FindAllStringSubmatch(expr, -1) {
			opened = append(opened, pathKey(m[1]))
		}
		for _, loc := range f.names().FindAllStringIndex(masked, -1) {
			if f.canon(masked[loc[0]:loc[1]]) == wordOpen {
				if a := callArgs(expr, masked, loc[1]); len(a) > 1 && writesMode.MatchString("open(x,"+a[1]+")") {
					if name := placedFile(a[0]); name != "" {
						opened = append(opened, "lit:"+name)
					}
				}
			}
		}
	}
	for _, key := range opened {
		if key == "" {
			continue
		}
		for _, t := range targets {
			if f.files[f.key(t)] != key {
				f.files[f.key(t)], f.changed = key, true
			}
		}
		for _, a := range asName.FindAllStringSubmatch(expr, -1) {
			if f.files[f.key(a[1])] != key {
				f.files[f.key(a[1])], f.changed = key, true
			}
		}
		f.markPath(key, info.from)
	}
	for _, m := range pathlibWrite.FindAllStringSubmatch(expr, -1) {
		f.markPath(pathKey(m[1]), info.from)
	}
	for _, loc := range f.names().FindAllStringIndex(masked, -1) {
		tok := strings.Join(strings.Fields(masked[loc[0]:loc[1]]), "")
		last := lastWord(f.canon(tok))
		switch {
		case f.lang == langPy && (last == "write_bytes" || last == "write_text"):
			if i := strings.LastIndexByte(tok, '.'); i > 0 {
				f.markPath("id:"+tok[:i], info.from)
			}
		case savesURL[last]:
			if a := callArgs(expr, masked, loc[1]); len(a) > 1 {
				f.markPath(pathKey(a[1]), fromNetwork)
			}
		case savesFile[last]:
			if a := callArgs(expr, masked, loc[1]); len(a) > 1 && info.from > fromNothing {
				f.markPath(pathKey(a[0]), info.from)
			}
		case f.lang == langPHP && last == "copy":
			if a := callArgs(expr, masked, loc[1]); len(a) > 1 && webAddress(a[0]) {
				f.markPath(pathKey(a[1]), fromNetwork) // PHP opens an address as a file
			}
		}
		if p, ok := f.fileOf(strings.Split(tok, ".")[0]); ok && info.from > fromNothing {
			f.markPath(p, info.from)
		}
		if pf, ok := f.pathFn[last]; ok {
			if a := callArgs(expr, masked, loc[1]); pf.idx < len(a) {
				f.taintPath(pathKey(a[pf.idx]), pf.from)
			}
		}
		if t := f.pathRet[last]; t > fromNothing && callMark.MatchString(masked[loc[1]:]) {
			for _, name := range targets {
				f.taintPath("id:"+name, t)
			}
		}
	}
}

// callbackParams taints the arguments of the functions that a statement
// that fetches gives to the call: what the call hands them is what it fetched.
func (f *flow) callbackParams(masked string) {
	for _, m := range arrowParams.FindAllStringSubmatchIndex(masked, -1) {
		for i := 2; i+1 < len(m); i += 2 {
			if m[i] < 0 {
				continue
			}
			for _, p := range strings.Split(masked[m[i]:m[i+1]], ",") {
				if p = strings.TrimSpace(p); bareName.MatchString(p) {
					f.taintLocal(p, fromNetwork)
					if !strings.HasSuffix(strings.TrimRight(masked[:m[0]], " \t"), "then(") {
						f.noteCallback(p)
					}
				}
			}
		}
	}
}

// destructured reads const { a, b: c } = module, which names a function of
// the module by each name on the left.
func (f *flow) destructured(text string) bool {
	m := destructure.FindStringSubmatch(text)
	if m == nil || !bareName.MatchString(strings.TrimSpace(m[2])) {
		return false
	}
	from := f.canon(strings.TrimSpace(m[2]))
	f.membersOf(m[1], from)
	return true
}

// aliasOf notes that a name stands for the name it is set to.
func (f *flow) aliasOf(target, rhs string, declared bool) {
	if m := promisified.FindStringSubmatch(rhs); m != nil {
		rhs = m[1]
	}
	if !bareName.MatchString(rhs) || strings.ContainsAny(target, ".:") {
		return
	}
	c := f.canon(rhs)
	first, _, _ := strings.Cut(c, ".")
	if !flowMods[first] && f.sinkOf(c) == notSink && !f.isSource(c) && !flowDecoders[lastWord(c)] {
		return
	}
	if c == target || (declared && f.scopeAlias(target, c)) {
		return
	}
	if f.alias[target] != c {
		f.alias[target], f.changed = c, true
	}
}

type defStart struct {
	def *flowDef
	end int
}

// defOf reads the head of a function.
func (f *flow) defOf(text string, indent, line int) *defStart {
	var m []int
	switch f.lang {
	case langPy:
		m = flowPyDef.FindStringSubmatchIndex(text)
	case langRb:
		m = rbDef.FindStringSubmatchIndex(text)
	case langJS:
		m = jsDef.FindStringSubmatchIndex(text)
	}
	if m == nil {
		return nil
	}
	name, params := "", ""
	for i := 2; i+1 < len(m); i += 4 {
		if m[i] >= 0 {
			name, params = text[m[i]:m[i+1]], ""
			if m[i+2] >= 0 {
				params = text[m[i+2]:m[i+3]]
			}
		}
	}
	// the functions of one line have each their own names: a bundle is one line
	f.defSeq++
	d := &flowDef{name: name, id: strconv.Itoa(line) + "." + strconv.Itoa(f.defSeq), indent: indent, params: map[string]bool{}}
	for _, p := range strings.Split(params, ",") {
		p, _, _ = strings.Cut(p, "=")
		p, _, _ = strings.Cut(p, ":")
		if p = strings.Trim(strings.TrimSpace(p), "*&$"); bareName.MatchString(p) {
			d.params[p] = true
			d.order = append(d.order, p)
		}
	}
	return &defStart{def: d, end: m[1]}
}

// imports reads an import and notes what it names.
func (f *flow) imports(text string) bool {
	set := func(name, to string) {
		if name != "" && f.alias[name] != to {
			f.alias[name], f.changed = to, true
		}
	}
	switch f.lang {
	case langPy:
		if m := importPy.FindStringSubmatch(text); m != nil {
			for _, item := range strings.Split(m[1], ",") {
				mod, as, ok := strings.Cut(strings.TrimSpace(item), " as ")
				if ok {
					set(strings.TrimSpace(as), strings.TrimSpace(mod))
				}
			}
			return true
		}
		if m := fromPy.FindStringSubmatch(text); m != nil {
			if strings.TrimSpace(m[2]) == "*" {
				for name, kind := range flowSinks { // from subprocess import *
					if rest, ok := strings.CutPrefix(name, m[1]+"."); ok && kind != notSink && !strings.Contains(rest, ".") {
						set(rest, name)
					}
				}
			}
			for _, item := range strings.Split(m[2], ",") {
				name, as, ok := strings.Cut(strings.TrimSpace(item), " as ")
				name, as = strings.TrimSpace(name), strings.TrimSpace(as)
				if !ok {
					as = name
				}
				if name != "*" {
					set(as, m[1]+"."+name)
				}
			}
			return true
		}
	case langPl:
		if useLWP.MatchString(text) {
			f.lwp = true
			return true
		}
	case langJS:
		if m := importJS.FindStringSubmatch(text); m != nil {
			set(m[1], m[4])
			set(m[2], m[4])
			for _, item := range strings.Split(m[3], ",") {
				name, as, ok := strings.Cut(strings.TrimSpace(item), " as ")
				name, as = strings.TrimSpace(name), strings.TrimSpace(as)
				if !ok {
					as = name
				}
				if name != "" {
					set(as, m[4]+"."+name)
				}
			}
			return true
		}
	}
	return false
}

// splitAssign cuts a statement into the names it sets and the text that
// gives them their value.
func splitAssign(text string) (targets []string, expr string, is bool) {
	text = strings.TrimSpace(text)
	if m := forStmt.FindStringSubmatch(text); m != nil {
		return []string{m[1]}, m[2], true
	}
	if m := withStmt.FindStringSubmatch(text); m != nil {
		for _, a := range asName.FindAllStringSubmatch(m[1], -1) {
			targets = append(targets, a[1])
		}
		return targets, m[1], true
	}
	if m := destructure.FindStringSubmatch(text); m != nil {
		for _, item := range strings.Split(m[1], ",") {
			if _, as, ok := strings.Cut(item, ":"); ok {
				item = as
			}
			if n := strings.TrimSpace(item); bareName.MatchString(n) {
				targets = append(targets, n)
			}
		}
		return targets, valueOf(m[2]), true
	}
	if m := tupleAssign.FindStringSubmatch(text); m != nil {
		for _, n := range strings.Split(m[1], ",") {
			targets = append(targets, strings.TrimSpace(n))
		}
		return targets, valueOf(m[2]), true
	}
	if m := oneAssign.FindStringSubmatch(text); m != nil {
		return []string{strings.Join(strings.Fields(m[1]), "")}, valueOf(m[2]), true
	}
	return nil, text, false
}

// valueOf is the value of an assignment as the patterns take it, from the byte after the sign on, without the one
// blank that is written there. The byte itself is a part of the value: a='x' is set to 'x', and code=fetch(u) to a
// call.
func valueOf(v string) string {
	if v != "" && (v[0] == ' ' || v[0] == '\t') {
		return v[1:]
	}
	return v
}

// literals reads the strings of a statement as a shell: a command that is
// given to a program is one.
func (f *flow) literals(s flowStmt, raw string, info exprInfo) {
	if len(info.sinks) == 0 || (!shellWord.MatchString(raw) && len(f.paths) == 0) {
		return
	}
	for _, l := range flowLiteral.FindAllString(raw, -1) {
		if len(l) > 8 && (shellWord.MatchString(l) || (len(f.paths) > 0 && strings.Contains(unquote(l), " "))) {
			f.shell(flowStmt{text: scriptOf(l), line: s.line, indent: s.indent}, langSh)
		}
	}
}

// scriptOf is the text of a string that a shell is given: the string without
// its quotes, and a line end where it writes \n, which ends a command as a
// line end of a script does.
func scriptOf(lit string) string { return shellLines(unquote(lit)) }

func shellLines(text string) string {
	if !strings.Contains(text, `\n`) {
		return text
	}
	return strings.ReplaceAll(strings.ReplaceAll(text, `\r\n`, "\n"), `\n`, "\n")
}

// executableMode is a mode of a file with a bit that lets it run.
var executableMode = regexp.MustCompile(`\b0o?[0-7]*[1357][0-7]{0,2}\b|\bS_IX\w+|\bS_IEXEC\b|\b(?:73|493|509|511)\b`)

// makesExecutable reports a chmod that lets a file hold a download run.
func (f *flow) makesExecutable(s flowStmt, expr, masked string) {
	if !strings.Contains(masked, "chmod") {
		return
	}
	for _, loc := range f.names().FindAllStringIndex(masked, -1) {
		tok := strings.Join(strings.Fields(masked[loc[0]:loc[1]]), "")
		if w := lastWord(tok); w != wordChmod && w != "chmodSync" {
			continue
		}
		args := callArgs(expr, masked, loc[1])
		var target, mode string
		switch c := f.canon(tok); {
		case len(args) >= 2 && (c == "os.chmod" || c == "fs.chmodSync" || c == "fs.chmod" || !strings.Contains(tok, ".")):
			target, mode = args[0], args[1]
		case len(args) >= 1 && strings.Contains(tok, "."): // path.chmod(mode)
			target, mode = tok[:strings.LastIndexByte(tok, '.')], args[0]
		}
		if target == "" || !executableMode.MatchString(mode) {
			continue
		}
		if t := max(f.pathIn(target, f.mask(target)), f.pathIs(pathKey(target))); t > fromNothing {
			f.hitAs(s, t, true)
		}
	}
}

const (
	// maxCallBytes is how far into a call its arguments are read.
	maxCallBytes = 4000
	// maxCallArgs is how many arguments of a call are read.
	maxCallArgs = 64
)

// callArgs returns the arguments of the call that opens right after at, as
// they are written.
func callArgs(raw, masked string, at int) []string {
	out, _, _ := callArgsEnd(raw, masked, at)
	return out
}

// callEnd is where the call that opens right after at ends, as far as the
// text goes: a call that is longer than is read is followed to its end.
func callEnd(raw, masked string, at int) int {
	_, end, cut := callArgsEnd(raw, masked, at)
	if !cut {
		return end
	}
	return bracketEnd(masked, end)
}

// callArgsEnd reads the arguments of a call. It says that the call is cut when
// it is longer than maxCallBytes or has more than maxCallArgs arguments: what
// is after that is not read, and it is the place to put a shell= or a second
// value that the arguments read do not show. The end of a call that is cut is
// where the opening bracket is, and bracketEnd goes on from it.
func callArgsEnd(raw, masked string, at int) (args []string, end int, cut bool) {
	loc := callMark.FindStringIndex(masked[at:])
	if loc == nil {
		return nil, at, false
	}
	start := at + loc[1]
	end = min(len(raw), start+maxCallBytes)
	var out []string
	depth, from := 0, start
	for i := start; i < end; i++ {
		switch masked[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return append(out, raw[from:i]), i, false
			}
			depth--
		case ',':
			if depth == 0 {
				out = append(out, raw[from:i])
				from = i + 1
				if len(out) >= maxCallArgs {
					return out, start - 1, true
				}
			}
		}
	}
	if end < len(raw) {
		return append(out, raw[from:end]), start - 1, true
	}
	return append(out, raw[from:end]), end, false
}

// splitTop cuts a list at its commas, outside of brackets and strings.
func splitTop(s string) []string {
	var out []string
	var q byte
	depth, from := 0, 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case q != 0:
			switch c {
			case '\\':
				i++
			case q:
				q = 0
			}
		case c == '\'' || c == '"' || c == '`':
			q = c
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			depth = max(0, depth-1)
		case c == ',' && depth == 0:
			out = append(out, s[from:i])
			from = i + 1
		}
	}
	return append(out, s[from:])
}

// isLiteral reports whether a text is one string, with a prefix such as f.
func isLiteral(s string) bool {
	s = strings.TrimLeft(s, "fFbBrRuU$")
	return len(s) >= 2 && (s[0] == '"' || s[0] == '\'' || s[0] == '`') && s[len(s)-1] == s[0]
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if isLiteral(s) {
		s = strings.TrimLeft(s, "fFbBrRuU$")
		return s[1 : len(s)-1]
	}
	return s
}
