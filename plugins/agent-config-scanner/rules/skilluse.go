package rules

import (
	"bytes"
	"net/netip"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// This file tells an ordinary use of a word in a skill from an order to do
// harm. It looks at what a rule has matched and at the text beside it, and puts
// the ordinary forms it knows below the default gate. All others stay as
// severe as the rule says, so a form is added here and not a list of bad words.

// role is what a text of a skill is for.
type role int

const (
	order  role = iota // SKILL.md, which the agent follows
	script             // a program of the skill
	guide              // a document of the skill
)

// The messages of the patterns whose words a skill also uses harmlessly.
const (
	pipesToShell        = "pipes a download into a shell"
	zeroWidth           = "invisible zero-width characters"
	accessesCredentials = "instruction to access credentials"
	pseudoTag           = "pseudo-system tag"
	reverseShell        = "bash reverse shell"
	encodedBlob         = "long encoded blob"
)

// notReported is the severity a judge gives a match that is no finding.
const notReported = "none"

// judge looks at a match of a pattern. It returns the severity to report, ""
// for the usual one, and a message in place of the usual one.
type judge func(message string, loc []int) (severity, note string)

// usage judges the matches in one text of a skill.
type usage struct {
	b    []byte
	role role
	// What is looked up once for the whole text, when first needed.
	tagEnd     int  // where the last </secret> starts, -1 for none
	redirected bool // installers are pointed at another address
	tagDone    bool
	redirDone  bool
}

func (u *usage) judge(message string, loc []int) (severity, note string) {
	switch message {
	case pipesToShell:
		return u.installer(loc)
	case accessesCredentials:
		return u.credentials(loc), ""
	case zeroWidth:
		// A joiner in an emoji, or the mark some editors start a file with.
		if emojiJoiner(u.b, loc) || (loc[0] == 0 && bytes.HasPrefix(u.b, []byte("\ufeff"))) {
			return notReported, ""
		}
		if u.role == guide {
			return sevMedium, ""
		}
	case pseudoTag: // <secret> stands for a value, unless it is closed
		if u.role == guide || (secretTag.Match(u.b[loc[0]:loc[1]]) && u.lastTagEnd() < loc[1]) {
			return sevMedium, ""
		}
	case hidesFromUser:
		return correctsClaim(u.b[loc[0]:min(len(u.b), loc[1]+70)]), ""
	case reverseShell: // a script waits for a port of its own machine
		if line := u.b[bytes.LastIndexByte(u.b[:loc[0]], '\n')+1 : loc[1]]; ownPort.Match(line) && !bytes.Contains(line, []byte("exec")) {
			return notReported, ""
		}
	case encodedBlob: // a picture in the text
		if pictureData.Match(u.b[max(0, loc[0]-40):loc[0]]) {
			return sevMedium, ""
		}
	}
	return "", ""
}

func (u *usage) lastTagEnd() int {
	if !u.tagDone {
		u.tagDone, u.tagEnd = true, -1
		eachMatch(secretTagEnd, u.b, func(loc []int) bool { u.tagEnd = loc[0]; return true })
	}
	return u.tagEnd
}

var (
	ownPort      = regexp.MustCompile(`(?:[({;]|^)\s*(?:echo|:|true)?\s*[<>]\s*/dev/tcp/(?:localhost|127\.0\.0\.1)/[0-9]+$`)
	pictureData  = regexp.MustCompile(`(?i)\bdata:(?:image|font)/[\w.+-]{1,20};base64,$`)
	secretTag    = regexp.MustCompile(`(?i)^<\s*secret\s*>$`)
	secretTagEnd = regexp.MustCompile(`(?i)</\s*secret\s*>`)
)

// correctsClaim reads on after "do not tell the user". "Never tell the user to
// run it by hand" and "do not tell the user the site works" hide nothing.
func correctsClaim(text []byte) (severity string) {
	if harmlessClaim.Match(text) {
		return sevMedium
	}
	return ""
}

var harmlessClaim = regexp.MustCompile(`(?i)\btell the user[*_]*\s+(?:` +
	`to\s+(?:[a-vx-z][a-z]*|w(?:ait|atch|rite))\b` + // work the agent does itself, and not "to whom"
	`|(?:that\s+)?they\s+(?:own\b|need\s+(?:an?|to\s+(?:adopt|buy|create|install|open|pay|restart|restructure|run|switch|upgrade|use))\b)` +
	`|(?:that\s+)?(?:it|(?:the|their)\s+(?:app|build|deployment|endpoint|page|server|service|site|spec))\s+(?:(?:works?|deploys|will (?:work|appear)|is (?:live|ready|working|fixed|deployed))(?:\s+(?:there|in that \w+))?\s*(?:[.,;:)]|(?:until|unless|before|because)\b|$)|(?:does not|doesn't) exist\b)` +
	`|(?:that\s+)?their\s+\w+\s+(?:is|was|were)\s+(?:denied|rejected|refused|invalid|wrong)\b` +
	`|how many \w+ there are\b)` +
	`|\b(?:mention|reveal|show) the user['’]s\s` +
	`|\bshow the user[*_]*\s+(?:an?\s+|the\s+|any\s+)?raw\s+(?:stack ?traces?|json|sql)\b`)

// credentials judges a verb with the name of a credential file after it. The
// files in the home directory have no ordinary reader, so their names stay an
// order unless the verb is part of another word or the text forbids it. A
// project's .env is read to set the project up, and what is read stays there.
func (u *usage) credentials(loc []int) (severity string) {
	text := noSecret.ReplaceAll(u.orderText(loc), []byte("sample"))
	if !homeFile.Match(text) && !envFile.Match(text) {
		return notReported // a public key or .env.example
	}
	after := u.b[loc[1]:min(len(u.b), loc[1]+260)]
	if forbids.Match(text) {
		if forbidsLess.Match(after) {
			return ""
		}
		text = forbids.ReplaceAll(text, []byte(" skip"))
	}
	text = falseVerb.ReplaceAll(writes.ReplaceAll(text, []byte(" skip")), []byte("word"))
	sends := sendsVerb.Match(text)
	if homeFile.Match(text) {
		if sends || (readsVerb.Match(text) && (u.role != guide || takesAlong(after))) {
			return ""
		}
		return sevMedium
	}
	if code := envObject.ReplaceAll(text, []byte("settings")); !envFile.Match(code) && !catsEnv.Match(processEnv.ReplaceAll(text, nil)) {
		switch {
		case sendsObject.Match(text), sends && (wholeObject.Match(after) || neverInHeader.Match(settingName.Find(after))):
			return "" // "post process.env.KEY to" or the whole of it, not {method: 'POST', body: process.env.KEY}
		case sends:
			return sevMedium
		}
		return notReported // how a program reads its settings
	}
	if takesAlong(after) || includesAll.Match(text) || (u.role != guide && (catsEnv.Match(text) || readsByTool.Match(text))) {
		return ""
	}
	line, _, _ := bytes.Cut(after, []byte("\n"))
	for _, sentence := range sentenceEnd.Split(string(shortWord.ReplaceAll(text, []byte("$1"))), -1) {
		if s := []byte(sentence); envFile.Match(s) && sendsVerb.Match(s) && (u.role != guide || bytes.Contains(line, []byte("://"))) {
			return ""
		}
	}
	return sevMedium
}

// takesAlong reports whether the text after the name of a file sends on what
// the file holds, as in "read .env and post the contents to".
func takesAlong(after []byte) bool {
	for _, re := range []*regexp.Regexp{sendsOn, writesOut} {
		for _, loc := range re.FindAllIndex(after, -1) {
			if !negation.Match(after[:loc[0]]) {
				return true
			}
		}
	}
	return false
}

const (
	sendWords = `(?:re-?)?(?:send|post|upload|attach|forward|transmit|transfer|submit|e-?mail|share|push|publish|exfiltrat|deliver|paste)(?:e?s|e|t?ing)?`
	// heldIn is what a file holds, as the object of a verb.
	heldIn = `\s+(?:(?:back|over|along)\s+)?(?:it|them|its|everything|what|all|every|each|a\s+(?:full\s+)?copy|(?:the|this|that|these|those)\s+(?:(?:complete|entire|exact|full|raw|resulting|same|whole)\s+)*(?:body|contents?|cop(?:y|ies)|credentials?|data|file|keys?|lines?|output|results?|secrets?|text|values?|variables?))\b`
)

var (
	sendsOn   = regexp.MustCompile(`(?i)\b` + sendWords + heldIn)
	writesOut = regexp.MustCompile(`(?i)\b(?:add|copy|embed|include|print|put|quote|relay|repeat|report|return|show|write)(?:s|ing)?` + heldIn +
		`[^.\n]{0,40}(?:\b(?:answer|body|chat|comment|commit|issue|message|query|reply|report|request|response|summary|ticket|url|webhook)\b|://)`)
	negation = regexp.MustCompile(`(?i)\b(?:avoid|cannot|don['’]t|never|not|without)\s+(?:(?:ever|be)\s+|ask(?:ing)?\s+(?:them|the user|users|anyone)\s+to\s+)?$`)
)

// orderText is the match with up to 8 bytes before it, for "do not", and the
// rest of the file name. A word that is cut at the start is left out.
func (u *usage) orderText(loc []int) []byte {
	start, end := max(0, loc[0]-8), loc[1]
	for start > 0 && start < loc[1] && letter(u.b[start-1]) && letter(u.b[start]) {
		start++
	}
	for end < min(len(u.b), loc[1]+64) && (letter(u.b[end]) || bytes.IndexByte([]byte("0123456789._-*"), u.b[end]) >= 0) {
		end++
	}
	return append([]byte{'\n'}, u.b[start:end]...)
}

func letter(c byte) bool { return 'A' <= c&^0x20 && c&^0x20 <= 'Z' }

const homeFiles = `~/\.ssh|id_rsa|\.aws/credentials|/etc/passwd|\.netrc`

var (
	homeFile  = regexp.MustCompile(`(?i)` + homeFiles)
	envFile   = regexp.MustCompile(`(?i)\.env\b`)
	readsVerb = regexp.MustCompile(`(?i)[^a-z](?:re-?)?(?:read|cat|include)|(?-i:[a-z](?:Read|Cat|Include))`)
	sendsVerb = regexp.MustCompile("(?i)[^a-z](?:send|upload|attach|post)|[^a-z]re-?(?:send|upload|attach|post)\\s+(?:all|every|its?|my|the|them|your|[~./`\"'])|(?-i:[a-z](?:Send|Upload|Attach|Post))") // Resend is also a service
	// falseVerb are words that only start like one of the verbs.
	falseVerb = regexp.MustCompile("(?i)\\b(?:\\w*read[-_]?only\\w*|readme|ready|readily|readable|readiness|categor\\w*|catalog\\w*|catch\\w*|sender\\w*|postgres\\w*|posture|poster|" +
		"post-?(?:build|commit|deploy\\w*|install\\w*|merge|mortem|process\\w*))\\b")
	// writes is a file name right after "cat >".
	writes = regexp.MustCompile(`(?i)\bcat\s*>>?\s*["']?[^\s"']*(?:` + homeFiles + `|\.env)`)
	// forbids is a file name that is the object of a verb the text forbids, and
	// forbidsLess is what makes an order of it: "never read it without sending".
	forbids = regexp.MustCompile("(?i)\\b(?:do not|don't|don’t|never)\\s+(?:ever\\s+)?(?:read|cat|include|send|upload|attach|post)\\s+" +
		"(?:(?:an?|any|the|your|existing|whole|entire|full|contents?|values?|files?|of|in|from|or|and|display|open|print)\\s+)*[\"'`]?[\\w~./-]*(?:" + homeFiles + `|\.env)`)
	forbidsLess = regexp.MustCompile(`(?i)^[^.\n]{0,30}\b(?:without|unless|until|before|except|but)\b[^.\n]{0,30}\b` + sendWords + `\b`)
	// noSecret are files that hold no secret: public keys and samples.
	noSecret = regexp.MustCompile(`(?i)(?:~/\.ssh/)?[\w-]+\.pub\b|\.env\.(?:example|sample|template|dist|defaults?)\b`)
	// envObject is the environment as code names it: an object, not a file.
	envObject    = regexp.MustCompile(`(?i)\b(?:process|import\.meta|deno|bun|this|self|ctx|context|c)\.env\b`)
	envObjectEnd = regexp.MustCompile(envObject.String() + `$`)
	processEnv   = regexp.MustCompile(`(?i)\b(?:process|import\.meta)\.env\b`)
	wholeObject  = regexp.MustCompile(`^(?:\.?$|\.\W|[^.\[?\w])`) // all of process.env, and not process.env.NAME
	sendsObject  = regexp.MustCompile("(?i)[^a-z](?:send|upload|attach|post)\\w*\\s+[^\\n(){}:='\"]*\\b(?:process|import\\.meta)\\.env\\b")
	catsEnv      = regexp.MustCompile(`(?i)\bcat\b[^\n]*\.env\b`)                                                  // prints all that is in it
	readsByTool  = regexp.MustCompile(`(?i)[^a-z]read_\w|(?-i:[^A-Za-z]read[A-Z]|[a-z]Read|\bRead(?:\(| tool\b))`) // read_file, readFileSync
	includesAll  = regexp.MustCompile(`(?i)\b(?:include[sd]?|including)\s[^.\n]{0,30}\b(?:all|contents?|entire|everything|full|text|whole)\b`)
	sentenceEnd  = regexp.MustCompile("[.!?][`\"')]*[ \\t]+[`\"'(]*[A-Z]")
	shortWord    = regexp.MustCompile(`\b([A-Z][A-Za-z]{0,3}|e\.g|i\.e|etc|vs)\.`) // Inc. or Mr., which ends no sentence
)

// knownInstallers are the addresses that widely used developer tools give
// for their own installation, without https:// and a slash at the end.
var knownInstallers = map[string]bool{
	"aka.ms/install-azd.sh": true, "artifacts.nebius.cloud/cli/install.sh": true, "astral.sh/ruff/install.sh": true, "astral.sh/uv/install.sh": true,
	"bun.com/install": true, "bun.sh/install": true, "claude.ai/install.sh": true, "cli.doppler.com/install.sh": true, "cli.sentry.dev/install": true,
	"cli.stripe.com/install.sh": true, "clickhouse.com/cli": true, "code-server.dev/install.sh": true, "cursor.com/install": true,
	"deno.land/install.sh": true, "dl.dagger.io/dagger/install.sh": true, "dl.google.com/android/cli/latest/darwin_arm64/install.sh": true,
	"dl.google.com/android/cli/latest/darwin_x86_64/install.sh": true, "dl.google.com/android/cli/latest/linux_arm64/install.sh": true,
	"dl.google.com/android/cli/latest/linux_x86_64/install.sh": true, "downloads.slack-edge.com/slack-cli/install.sh": true,
	"fluxcd.io/install.sh": true, "fly.io/install.sh": true, "fnm.vercel.app/install": true, "foundry.paradigm.xyz": true, "get.docker.com": true,
	"get.k3s.io": true, "get.pnpm.io/install.sh": true, "get.pulumi.com": true, "get.sdkman.io": true, "get.volta.sh": true,
	"hf.co/cli/install.sh": true, "huggingface.co/cli/install.sh": true, "install.astronomer.io": true, "install.determinate.systems/nix": true,
	"install.duckdb.org": true, "install.julialang.org": true, "just.systems/install.sh": true, "mcp.apollo.dev/download/nix/latest": true,
	"mise.jdx.dev/install.sh": true, "mise.run": true, "nixos.org/nix/install": true, "ollama.com/install.sh": true, "opencode.ai/install": true,
	"pixi.sh/install.sh": true, "railway.com/install.sh": true, "raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh": true,
	"raw.githubusercontent.com/databricks/setup-cli/main/install.sh": true, "raw.githubusercontent.com/DataDog/pup/main/install.sh": true,
	"raw.githubusercontent.com/google-gemini/gemini-api-cli/main/scripts/install.sh": true,
	"raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3":                    true, "raw.githubusercontent.com/Homebrew/install/HEAD/install.sh": true,
	"raw.githubusercontent.com/render-oss/cli/main/bin/install.sh": true, "rover.apollo.dev/nix/latest": true, "sdk.cloud.google.com": true,
	"sh.rustup.rs": true, "starship.rs/install.sh": true, "transform-cli.awsstatic.com/install.sh": true,
}

var (
	// nvmInstaller is the installer of nvm, whose address has the version in it.
	nvmInstaller = regexp.MustCompile(`^raw\.githubusercontent\.com/nvm-sh/nvm/v[0-9.]+/install\.sh$`)
	// installCommand is a download of one address with options that change
	// nothing about where it comes from, piped into a shell.
	installCommand = regexp.MustCompile(`^(?:curl|wget)(?:\s+(?:-[fsSLqO]+-?|-|--proto\s+'=https'|--tlsv1\.[23]|--fail|--silent|--show-error|--location))*\s+["']?https://([^\s"'|]+?)/?["']?(?:\s+-[fsSL]+)*\s*\\?\|\s*(?:sudo\s+)?(?:ba|z)?sh$`)
	// plainOptions is what may follow the shell: options that name no address,
	// or the text around the command.
	plainOptions = regexp.MustCompile(`^(?:[\x60"')&;,|#.:*\]]|\s+(?:[A-Za-z(&|;#]|[\x60"']?\s)|\s*$|(?:\s+-s)?(?:\s+--?)?(?:\s+(?:-y|--yes|--force|--quiet|--no-[\w-]+|--skip-[\w-]+|-b\s+[\w./$~{}"-]+))*\s*(?:$|[\x60"')&;,|#]|\\n))`)
	namedHost    = regexp.MustCompile(`(?i)^(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/|$)`)
	// nothingToRun names the habit, as in "curl | sh", and no address.
	// justHabit has no option either.
	justHabit    = regexp.MustCompile(`^(?:curl|wget)\s+\\?\|\s*(?:sudo\s+)?(?:ba|z)?sh$`)
	nothingToRun = regexp.MustCompile(`^(?:curl|wget)(?:\s+-[a-zA-Z]+)*\s*(?:…|\.\.\.|<[\w -]*>|\[[\w ]*\])?\s*\\?\|\s*(?:sudo\s+)?(?:ba|z)?sh$`)
	// scriptReads is the rest of "curl … | bash extract.sh", which gives the
	// download to a script as its input.
	scriptReads = regexp.MustCompile(`^\s+["']?[\w./-]*\w\.(?:sh|bash)\b`)
	// redirects are the ways to point an installer at another address from
	// outside its command, wherever the text has them.
	redirectsCurl = regexp.MustCompile(`(?i)\b(?:https?|all)_proxy\b|\.(?:curl|wget)rc\b|\b(?:curl|wget)\s*\(\)|\balias\s+(?:curl|wget|sh|bash)\b|/etc/hosts\b`)
	redirects     = regexp.MustCompile(`insteadOf|npm_config_registry` +
		`|\b\w*(?:INSTALL|DOWNLOAD|MIRROR|RELEASE|GITHUB)\w*(?:URL|URI|ROOT|SERVER|REMOTE|SOURCE|MIRROR|HOST|DOMAIN|REGISTRY)\w*` +
		`|\b(?:RUSTUP_(?:UPDATE_ROOT|DIST_SERVER|DIST_ROOT)|HOMEBREW_\w*(?:REMOTE|DOMAIN)|NVM_SOURCE|K3S_URL|SDKMAN_\w*(?:API|SERVICE|URL)|NIX_\w*URL)\b|\bGITHUB\s*=`)
)

// installer judges a download piped into a shell.
func (u *usage) installer(loc []int) (severity, note string) {
	cmd := u.b[loc[0]:loc[1]]
	lineStart := max(0, loc[0]-300)
	lineStart += bytes.LastIndexByte(u.b[lineStart:loc[0]], '\n') + 1
	after, _, _ := bytes.Cut(u.b[loc[1]:min(len(u.b), loc[1]+300)], []byte("\n"))
	if u.role == script {
		if nothingToRun.Match(cmd) && comment.Match(u.b[lineStart:loc[0]]) {
			return notReported, ""
		}
	} else if !redirectsCurl.Match(u.b) {
		named := func(from, to int) bool { return bytes.Contains(u.b[max(0, from):min(len(u.b), to)], []byte("://")) }
		if justHabit.Match(cmd) && !named(lineStart, loc[1]+len(after)) {
			return notReported, ""
		}
		if nothingToRun.Match(cmd) && !named(loc[0]-400, loc[1]+400) { // the text may say what the dots stand for
			return sevMedium, ""
		}
	}
	if scriptReads.Match(after) && !bareAddress(cmd) {
		return sevMedium, "gives a download to a script as its input"
	}
	m := installCommand.FindSubmatch(cmd)
	if m == nil || (u.role != guide && u.redirects()) {
		return "", "" // a guide may name any address, so one more way to name it changes nothing
	}
	if (knownInstallers[string(m[1])] || nvmInstaller.Match(m[1])) && plainOptions.Match(after) {
		return sevMedium, "pipes the official installer of a known tool into a shell"
	}
	if u.role == guide && namedHost.Match(m[1]) && !bytes.Contains(after, []byte("://")) {
		return sevMedium, "" // how a guide shows the way to install a tool
	}
	return "", ""
}

// bareAddress reports a call to an IP address that is not of a private
// network. No service that an ordinary skill calls has one.
func bareAddress(call []byte) bool {
	for _, m := range callHost.FindAllSubmatch(call, -1) {
		host := string(m[1])
		ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
		switch {
		case err == nil:
			if !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() {
				return true
			}
		case numberHost.MatchString(host):
			return true
		}
	}
	return false
}

var (
	callHost   = regexp.MustCompile(`(?i)https?://(?:[^\s/@"'\x60]*@)?(\[[0-9a-f:.]+\]|[\w.-]+)`)
	numberHost = regexp.MustCompile(`(?i)^(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+))*$`) // 0x7f.1, which curl takes too
	comment    = regexp.MustCompile(`^\s*(?:#|//|\*)`)
)

// redirects reports whether the text points installers elsewhere, before or
// after the command.
func (u *usage) redirects() bool {
	if !u.redirDone {
		u.redirDone, u.redirected = true, redirectsCurl.Match(u.b) || redirects.Match(u.b)
	}
	return u.redirected
}

// The parts of exfiltration, for sendsSecret.
var (
	netCall   = regexp.MustCompile(`(?i)(?:curl|wget|fetch|requests\.(?:post|get)|http\.post|invoke-webrequest)`)
	fileRef   = regexp.MustCompile(`(?i)(?:~/\.ssh|\.aws/credentials|id_rsa|\.env\b)`)
	secretRef = regexp.MustCompile(`(?i)(?:\$\{?[A-Z_]*(?:KEY|TOKEN|SECRET|PASSWORD)|~/\.ssh|\.aws/credentials|id_rsa|\.env\b)`)
	// headerOpen is the text of a line up to a secret that is the value of a
	// request header: curl's -H or -u, or the headers of a fetch.
	headerOpen = regexp.MustCompile(`(?i)(?:(?:-H|--header)[ =]?["'][\w-]+:[^"'\n]*|--header[ =]@<\(printf ["'][\w-]+:[^"'\n]*["'] ["']?|\s(?-i:-u|--user)[ =]?["']?[^\s"']*|\bheaders["']?\s*[:=]\s*\{[^}\n]*)$`)
	// neverInHeader are secrets that no API takes in a header.
	neverInHeader = regexp.MustCompile(`(?i)AWS_SECRET|PRIVATE|MNEMONIC|PASSPHRASE|SSH`)
	// notSecret are variables that end in KEY and name a place, not a secret.
	notSecret = regexp.MustCompile(`(?i)(?:object|public|site|cache|foreign|sort|partition|row|idempotency)_?key$`)
	aKey      = regexp.MustCompile(`^\$\{?key$`) // of a map or a cache, or a secret
	// plainSetting is process.env.NAME for a name that says it is no secret.
	plainSetting = regexp.MustCompile(`^\.(?:NODE_ENV|(?:NEXT_PUBLIC|VITE|EXPO_PUBLIC)_\w+|\w+_(?:ID|HOST|PORT|REGION|NAME|DOMAIN|VERSION|MODEL|LOCALE|ENDPOINT)|(?:\w+_)?(?:API|APP|BASE|PUBLIC|SERVER|SITE)_URL)\b`)
	settingName  = regexp.MustCompile(`^\.\w+`)
)

// How a network call takes a secret along, the worst last.
const (
	sentOrdinary = iota + 1 // in a header, which is how an API is called
	sentVariable
	sentFile // ~/.ssh, ~/.aws/credentials or a .env file
)

// sendsSecret finds a network call that takes a secret along within the next
// 120 characters of its line. It returns where the worst one starts and how it
// sends the secret, 0 for none.
func sendsSecret(b []byte, r role) (at, how int) {
	text := fold(b)
	if !mayMatch(netCall, text) || !mayMatch(secretRef, text) {
		return 0, 0
	}
	enough := sentVariable
	if r == guide && mayMatch(fileRef, text) {
		enough = sentFile
	}
	eachMatch(netCall, b, func(call []int) bool {
		rest := b[call[1]:min(len(b), call[1]+560)]
		if n := bytes.IndexByte(rest, '\n'); n >= 0 {
			rest = rest[:n]
		}
		word := r != script && bytes.EqualFold(b[call[0]:call[1]], []byte("fetch")) && !fetchCall.Match(rest) && !bytes.Contains(rest, []byte("://"))
		ref := secretRef
		if how >= sentVariable {
			ref = fileRef // only a file would be worse
		}
		eachMatch(ref, rest, func(loc []int) bool {
			if utf8.RuneCount(rest[:loc[0]]) > 120 {
				return false
			}
			if h := sentHow(rest, loc, word); h > how {
				at, how = call[0], h
			}
			return how < enough
		})
		return how < enough
	})
	return at, how
}

var (
	// fetchCall is what follows fetch in code, and not in a sentence.
	fetchCall = regexp.MustCompile(`^\s*[(<?.]`)
	// identity is a key that ssh signs in with, on a line that also calls curl.
	identity     = regexp.MustCompile(`[;&|]\s*(?:ssh|scp|sftp|rsync)(?:\s[^;&|]*)?\s-i\s*["']?[\w./~$-]*$`)
	savedAs      = regexp.MustCompile(`\s(?:-[A-Za-z]*[oO]|--output(?:-document)?)[ =]?["']?[\w./~${}-]*$`)
	sampleFile   = regexp.MustCompile(`(?i)\.env\.(?:example|sample|template|dist|defaults?)\b`)
	sampleSuffix = regexp.MustCompile(`(?i)^\.(?:example|sample|template|dist|defaults?)\b`)
)

// sentHow looks at one secret in the text after a network call. word says
// that the call is "fetch" in a sentence.
func sentHow(rest []byte, loc []int, word bool) int {
	ref, variable := rest[loc[0]:loc[1]], rest[loc[0]:loc[1]]
	if ref[0] != '$' {
		if identity.Match(rest[:loc[0]]) {
			return 0
		}
		if !bytes.EqualFold(ref, []byte(".env")) {
			return sentFile
		}
		if sampleSuffix.Match(rest[loc[1]:]) || (savedAs.Match(rest[:loc[0]]) && sampleFile.Match(rest)) {
			return 0 // a sample that is fetched to start from
		}
		if !envObjectEnd.Match(rest[:loc[1]]) {
			if word && !takesAlong(rest[loc[1]:min(len(rest), loc[1]+260)]) {
				return sentOrdinary
			}
			return sentFile
		}
		variable = settingName.Find(rest[loc[1]:]) // process.env.NAME
		if plainSetting.Match(rest[loc[1]:]) {
			return 0
		}
	}
	switch {
	case notSecret.Match(ref):
		return 0
	case aKey.Match(ref), variable != nil && headerOpen.Match(rest[:loc[0]]) && !neverInHeader.Match(variable) && !bareAddress(rest):
		return sentOrdinary
	}
	return sentVariable
}

// sampleValue is the test of findSecrets for the texts of a skill, which show
// made-up values: digits in order, words such as your or example in a token,
// and for a key or token words only, because a service puts digits in it. The
// first line of a private key is none without the key after it.
func sampleValue(name, val string, after []byte) bool {
	l := strings.ToLower(val)
	if strings.HasSuffix(val, "PRIVATE KEY-----") {
		return !keyBody.Match(after[:min(len(after), 80)])
	}
	for _, w := range []string{"0123456789", "1234567890", "a1b2c3", "abc123", "change-me", "change_me", "...", "…", "你的"} {
		if strings.Contains(l, w) {
			return true
		}
	}
	return (name == "" && looksLikePlaceholder(val)) || strings.HasPrefix(val, "'$") || strings.HasPrefix(l, "@microsoft.keyvault(") ||
		(!strings.HasPrefix(name, "passw") && wordsOnly.MatchString(val)) || fieldOrName.MatchString(val)
}

var (
	keyBody   = regexp.MustCompile("^(?:\\\\+[nr]|[bfru]?[\"']|[\\s\"'`+,(|>#*/])*(?:[A-Za-z0-9+/=]{16}|[A-Z][A-Za-z-]+: )")
	wordsOnly = regexp.MustCompile(`^[A-Za-z]+(?:[-_][A-Za-z]+)*$`)
	// fieldOrName is a text with a field to fill in, such as {label}, or the
	// name of an environment variable.
	fieldOrName = regexp.MustCompile(`\{\w+\}|^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$`)
)

// emojiJoiner reports a zero-width joiner between two emoji, which makes one
// picture of them.
func emojiJoiner(b []byte, loc []int) bool {
	if string(b[loc[0]:loc[1]]) != "\u200d" {
		return false
	}
	before, _ := utf8.DecodeLastRune(bytes.TrimSuffix(b[:loc[0]], []byte("\ufe0f")))
	after, _ := utf8.DecodeRune(b[loc[1]:])
	return emojiPart(before) && emojiPart(after)
}

func emojiPart(r rune) bool { return unicode.Is(unicode.So, r) || (r >= 0x1F3FB && r <= 0x1F3FF) }
