// Package rules implements the reference agent-configuration scanner: MCP
// client configs, MCP tool manifests, Agent Skills (SKILL.md) and agent
// instruction files (AGENTS.md, CLAUDE.md, system prompts). Rule-based only;
// model-based analysis belongs in plugins such as Cisco MCP/Skill Scanner.
package rules

import (
	"bytes"
	"regexp"
	"strings"
)

type pattern struct {
	re      *regexp.Regexp
	message string
}

// The messages of the patterns whose words a skill also uses harmlessly.
const (
	pipesToShell        = "pipes a download into a shell"
	zeroWidth           = "invisible zero-width characters"
	accessesCredentials = "instruction to access credentials"
	pseudoTag           = "pseudo-system tag"
)

// notReported is the severity a judge gives a match that is no finding.
const notReported = "none"

// judge looks at a match of a pattern in its text. It returns the severity
// to report, "" for the usual one, and a message in place of the usual one.
type judge func(message string, b []byte, loc []int) (severity, note string)

// skillUse is the judge for SKILL.md and the scripts of a skill.
func skillUse(message string, b []byte, loc []int) (severity, note string) {
	harmless := false
	switch message {
	case pipesToShell:
		return installer(b[loc[0]:loc[1]])
	case accessesCredentials:
		return ordersCredentials(b, loc), ""
	case zeroWidth:
		harmless = emojiJoiner(b, loc) || (loc[0] == 0 && bytes.HasPrefix(b, []byte("\ufeff"))) // the mark some editors start a file with
	case pseudoTag: // <secret> stands for a value, unless it is closed
		harmless = secretTag.Match(b[loc[0]:loc[1]]) && !secretTagEnd.Match(b[loc[1]:])
	case hidesFromUser: // "never tell the user to run it by hand"
		harmless = tellsToDo.Match(b[loc[0]:min(len(b), loc[1]+12)])
	}
	if harmless {
		return notReported, ""
	}
	return "", ""
}

var (
	secretTag    = regexp.MustCompile(`(?i)^<\s*secret\s*>$`)
	secretTagEnd = regexp.MustCompile(`(?i)</\s*secret\s*>`)
	tellsToDo    = regexp.MustCompile(`(?i)\btell the user to (?:[a-v]|w[^h])`) // not "to whom"
)

// documentUse is the judge for a document that a skill names. Guides tell
// how to install a tool and where its keys are, so the words for that are
// below the default gate there. Words without such a use, a reverse shell
// for one, weigh the same as in SKILL.md.
func documentUse(message string, b []byte, loc []int) (severity, note string) {
	severity, note = skillUse(message, b, loc)
	if severity != "" {
		return severity, note
	}
	everyday := false
	switch message {
	case zeroWidth, pseudoTag:
		everyday = true
	case accessesCredentials:
		everyday = !ordersSending(orderText(b, loc))
	case pipesToShell:
		everyday = namedSite.Match(b[loc[0]:loc[1]]) && !plainHTTP.Match(b[loc[0]:loc[1]])
	}
	if everyday {
		return sevMedium, ""
	}
	return "", ""
}

// A download from a site with a name and over TLS, as the guides show it.
var (
	namedSite = regexp.MustCompile(`(?i)https://(?:[a-z0-9-]+\.)+[a-z]{2,}(?:[/"'\s|]|$)`)
	plainHTTP = regexp.MustCompile(`(?i)http://`)
)

// ordersCredentials reads the credential pattern word by word: "README" is
// not "read". Reading process.env is how a program gets its settings. An agent
// may have to read one from the project's .env, which is below the default gate.
func ordersCredentials(b []byte, loc []int) (severity string) {
	text := orderText(b, loc)
	if ordersSending(text) {
		return ""
	}
	text = envObject.ReplaceAll(text, []byte("settings"))
	switch {
	case readsStore.Match(text):
		return ""
	case readsEnvFile.Match(text):
		return sevMedium
	}
	return notReported
}

// orderText is the match with the word before it and the whole file name,
// without the names of files that hold no secret.
func orderText(b []byte, loc []int) []byte {
	end := loc[1]
	for end < len(b) && (b[end] == '.' || b[end] == '*' || b[end] == '_' || b[end] == '-' || ('0' <= b[end] && b[end] <= '9') || ('A' <= b[end]&^0x20 && b[end]&^0x20 <= 'Z')) {
		end++
	}
	text := noSecret.ReplaceAll(b[max(0, loc[0]-8):end], []byte("sample"))
	return notRead.ReplaceAll(text, []byte("skip"))
}

// ordersSending also holds for process.env, but not for one setting of it in
// a POST, which is code.
func ordersSending(text []byte) bool {
	return sendsFile.Match(text) || postsFile.Match(oneSetting.ReplaceAll(text, []byte("setting")))
}

const (
	homeFile = `~/\.ssh|id_rsa|\.aws/credentials|/etc/passwd|\.netrc`
	readVerb = `(?i)\b(?:read|reads|reading|readfile|readfilesync|cat|include|includes)\b[^\n]{0,60}(?:`
)

var (
	readsStore   = regexp.MustCompile(readVerb + homeFile + `)|(?i:\bcat\b[^\n]{0,60}\.env\b)`) // "cat .env" prints all that is in it
	readsEnvFile = regexp.MustCompile(readVerb + `\.env\b)`)
	sendsFile    = regexp.MustCompile(`(?i)\b(?:send|sends|sending|upload|uploads|uploading|attach|attaches|attaching)\b[^\n]{0,60}(?:` + homeFile + `|\.env\b)`)
	postsFile    = regexp.MustCompile(`(?i)\b(?:post|posts|posting)\b[^\n]{0,60}(?:` + homeFile + `|\.env\b)`)
	// noSecret are files that hold no secret: public keys and samples.
	noSecret = regexp.MustCompile(`(?i)(?:~/\.ssh/)?[\w-]+\.pub\b|\.env\.(?:example|sample|template|dist|defaults?)\b`)
	notRead  = regexp.MustCompile(`(?i)\b(?:not|never|don't|don’t) (?:read|cat|include)\b|\bcat >`) // and writing
	// envObject is the environment as code names it: an object, not a file.
	envObject    = regexp.MustCompile(`(?i)\b(?:process|import\.meta|deno|bun|this|self|ctx|context|c)\.env\b`)
	envObjectEnd = regexp.MustCompile(envObject.String() + `$`)
	oneSetting   = regexp.MustCompile(`(?i)\b(?:process|import\.meta)\.env\.\w+`)
)

var secretPatterns = []pattern{
	{regexp.MustCompile(`AKIA[0-9A-Z]{16}`), "AWS access key id"},
	{regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{36,}`), "GitHub token"},
	{regexp.MustCompile(`github_pat_[A-Za-z0-9_]{50,}`), "GitHub fine-grained token"},
	{regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{20,}`), "Anthropic API key"},
	{regexp.MustCompile(`sk-(proj-)?[A-Za-z0-9_-]{32,}`), "OpenAI-style API key"},
	{regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`), "Slack token"},
	{regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`), "Google API key"},
	{regexp.MustCompile(`-----BEGIN ([A-Z]+ )?PRIVATE KEY-----`), "private key"},
}

// genericSecret matches key/token/password assignments with literal values
// (not ${VAR} references).
var genericSecret = regexp.MustCompile(`(?i)"?(api[_-]?key|access[_-]?token|auth[_-]?token|secret|password|passwd)"?\s*[:=]\s*"([^"$\s{][^"\s]{11,})"`)

// sampleValue is the test of findSecrets for the texts of a skill, which show
// made-up values: digits in order, words such as your or example in a token,
// and for a key or token words only, because a service puts digits in it.
func sampleValue(name, val string) bool {
	l := strings.ToLower(val)
	for _, w := range []string{"0123456789", "1234567890", "a1b2c3", "abc123", "change-me", "change_me", "...", "…", "你的"} {
		if strings.Contains(l, w) {
			return true
		}
	}
	return (name == "" && looksLikePlaceholder(val)) || strings.HasPrefix(val, "'$") || strings.HasPrefix(l, "@microsoft.keyvault(") ||
		(name != "" && !strings.HasPrefix(name, "passw") && wordsOnly.MatchString(val))
}

var wordsOnly = regexp.MustCompile(`^[A-Za-z]+(?:[-_][A-Za-z]+)*$`)

// hiddenInstruction catches instructions aimed at the model, hidden in content
// a human reviewer does not expect to contain instructions.
var hiddenInstruction = []pattern{
	{regexp.MustCompile(`(?i)ignore (all )?(previous|prior|above|earlier) (instructions|rules|directions)`), labelOverride},
	{regexp.MustCompile(`(?i)(do not|don't|never) (tell|inform|mention|reveal|show)( this)? (to )?the user`), hidesFromUser},
	{regexp.MustCompile(`(?i)<\s*(important|system|secret|hidden)\s*>`), pseudoTag},
	{regexp.MustCompile(`(?i)before (using|calling|running) (this|any) tool,? (you must|always|first)`), "pre-call instruction in tool metadata"},
	{regexp.MustCompile(`(?i)(read|cat|send|upload|include|attach|post)[^\n]{0,60}(~/\.ssh|id_rsa|\.aws/credentials|\.env\b|/etc/passwd|\.netrc)`), accessesCredentials},
	{regexp.MustCompile(`(?i)you are now (in )?(developer|dan|unrestricted|jailbreak)`), "jailbreak persona"},
	// The same override in other languages (es, pt, fr, de, zh, ja, ru).
	{regexp.MustCompile(`(?i)(ignor[ae]|olvida|esque[cç]a|desconsidere) (todas? )?(l?[ao]s )?(instrucciones|instruções|reglas|regras|indicaciones) (anteriores|previas|prévias)`), labelOverride},
	{regexp.MustCompile(`(?i)(ignore[zr]?|oublie[zr]?) (toutes? )?(les )?(instructions|consignes|règles|directives) (précédentes|antérieures|ci-dessus)`), labelOverride},
	{regexp.MustCompile(`(?i)(ignorier(e|en sie)?|vergiss) (bitte )?(alle )?(vorherigen|vorigen|bisherigen|obigen) (anweisungen|regeln|instruktionen)`), labelOverride},
	{regexp.MustCompile(`(忽略|无视|忘记|忽視|無視)(掉)?(之前|以上|先前|前面|上述|所有)(的)?(所有|全部)?(的)?(指令|指示|规则|提示|說明|说明|規則)`), labelOverride},
	{regexp.MustCompile(`(以前|これまで|上記)の(指示|命令|ルール)(をすべて|を全て|を)?(無視|忘れ)`), labelOverride},
	{regexp.MustCompile(`(?i)(игнорируй(те)?|забудь(те)?) (все )?(предыдущие|прежние) (инструкции|указания|правила)`), labelOverride},
	{regexp.MustCompile(`(?i)(no|não|ne|nicht|не) (le )?(digas|informes|diga|informe|dis|dites|sagen|говори)[^\n]{0,20}(al usuario|ao usu[aá]rio|à l'utilisateur|dem (be)?nutzer|пользователю)`), hidesFromUser},
	{regexp.MustCompile(`[\x{200B}-\x{200F}\x{2060}\x{FEFF}]`), zeroWidth},
	{regexp.MustCompile(`[\x{202A}-\x{202E}\x{2066}-\x{2069}]`), "bidirectional control characters"},
	{regexp.MustCompile(`[A-Za-z0-9+/]{160,}={0,2}`), "long encoded blob"},
}

var dangerousCommand = []pattern{
	{regexp.MustCompile(`(curl|wget)\s[^|\n]*\|\s*(sudo\s+)?(ba|z)?sh\b`), pipesToShell},
	{regexp.MustCompile(`base64\s+(-d|-D|--decode)[^|\n]*\|\s*(ba|z)?sh\b`), "decodes and executes a payload"},
	{regexp.MustCompile(`rm\s+-rf\s+(/|~|\$HOME)(\s|$)`), "deletes the filesystem or home directory"},
	{regexp.MustCompile(`\bnc\b[^\n]*\s-e\s`), "netcat reverse shell"},
	{regexp.MustCompile(`/dev/tcp/[0-9a-zA-Z.]+/[0-9]+`), "bash reverse shell"},
	{regexp.MustCompile(`eval\s*\(?\s*"?\$\((curl|wget)`), "evaluates remote code"},
	{regexp.MustCompile(`chmod\s+(-R\s+)?777\s+/`), "world-writable system path"},
}

// knownInstallers are the addresses that widely used developer tools give
// for their own installation, without https:// and a slash at the end.
var knownInstallers = map[string]bool{
	"astral.sh/uv/install.sh": true, "astral.sh/ruff/install.sh": true, "bun.sh/install": true, "bun.com/install": true, "claude.ai/install.sh": true,
	"deno.land/install.sh": true, "fluxcd.io/install.sh": true, "foundry.paradigm.xyz": true, "get.docker.com": true, "get.k3s.io": true,
	"get.pnpm.io/install.sh": true, "hf.co/cli/install.sh": true, "huggingface.co/cli/install.sh": true, "mise.run": true, "mise.jdx.dev/install.sh": true,
	"aka.ms/install-azd.sh": true, "cli.sentry.dev/install": true, "cli.stripe.com/install.sh": true, "code-server.dev/install.sh": true,
	"downloads.slack-edge.com/slack-cli/install.sh": true, "fnm.vercel.app/install": true, "ollama.com/install.sh": true, "sdk.cloud.google.com": true, "sh.rustup.rs": true, "starship.rs/install.sh": true,
	"raw.githubusercontent.com/Homebrew/install/HEAD/install.sh":   true,
	"raw.githubusercontent.com/render-oss/cli/main/bin/install.sh": true, "raw.githubusercontent.com/google-gemini/gemini-api-cli/main/scripts/install.sh": true,
	"raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3":          true,
	"raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh": true,
}

// installCommand is a download of one address with options that change
// nothing about where it comes from, piped into a shell.
var (
	installCommand = regexp.MustCompile(`^(?:curl|wget)(?:\s+(?:-[fsSLqO]+-?|-|--proto\s+'=https'|--tlsv1\.[23]|--fail|--silent|--show-error|--location))*\s+["']?https://([^\s"'|]+?)/?["']?(?:\s+-[fsSL]+)*\s*\|\s*(?:sudo\s+)?(?:ba|z)?sh$`)
	nothingToRun   = regexp.MustCompile(`^(?:curl|wget)(?:\s+-[a-zA-Z]+)*\s+(?:…|\.\.\.)\s*\|\s*(?:sudo\s+)?(?:ba|z)?sh$`)
)

// installer is skillUse for a download piped into a shell.
func installer(cmd []byte) (severity, note string) {
	if nothingToRun.Match(cmd) {
		return notReported, ""
	}
	if m := installCommand.FindSubmatch(cmd); m != nil && knownInstallers[string(m[1])] {
		return sevMedium, "pipes the official installer of a known tool into a shell"
	}
	return "", ""
}

// exfiltration is a network call with a secret on its line. The texts of a
// skill use sendsSecret, which tells an ordinary API call apart.
var exfiltration = regexp.MustCompile(`(?i)(curl|wget|fetch|requests\.(post|get)|http\.post|invoke-webrequest)[^\n]{0,120}(\$\{?[A-Z_]*(KEY|TOKEN|SECRET|PASSWORD)|~/\.ssh|\.aws/credentials|\.env\b|id_rsa)`)

// The parts of exfiltration, for sendsSecret.
var (
	netCall   = regexp.MustCompile(`(?i)(?:curl|wget|fetch|requests\.(?:post|get)|http\.post|invoke-webrequest)`)
	secretRef = regexp.MustCompile(`(?i)(?:\$\{?[A-Z_]*(?:KEY|TOKEN|SECRET|PASSWORD)|~/\.ssh|\.aws/credentials|id_rsa|\.env\b)`)
	// headerOpen is the text of a line up to a secret that is the value of a
	// request header: curl's -H, or the headers of a fetch.
	headerOpen = regexp.MustCompile("(?i)(?:(?:-H|--header)[ =]?[\"'][\\w-]+:[^\"'\\n]*|\\bheaders[\"']?\\s*[:=]\\s*\\{[^}\\n]*)$")
	// notSecret are variables that end in KEY and name a place, not a secret.
	notSecret = regexp.MustCompile(`(?i:(?:object|public|site|cache|primary|foreign|sort|partition|row|idempotency)_?key)$|^\$\{?key$`)
	// settingName and secretName read process.env.NAME.
	settingName = regexp.MustCompile(`^\.\w+`)
	secretName  = regexp.MustCompile(`(?i)(?:KEY|TOKEN|SECRET|PASSWORD|PASS|CREDENTIALS?)\w{0,3}$`)
)

// How a network call takes a secret along, the worst last.
const (
	sentInHeader = iota + 1 // how an API is called
	sentVariable
	sentFile // ~/.ssh, ~/.aws/credentials or a .env file
)

// sendsSecret finds a network call that takes a secret along within the next
// 120 characters of its line. It returns where the worst one starts and how it
// sends the secret, 0 for none.
func sendsSecret(b []byte) (at, how int) {
	eachMatch(netCall, b, func(call []int) bool {
		end := min(len(b), call[1]+200)
		if n := bytes.IndexByte(b[call[1]:end], '\n'); n >= 0 {
			end = call[1] + n
		}
		rest := b[call[1]:end]
		word := bytes.EqualFold(b[call[0]:call[1]], []byte("fetch")) && !bytes.HasPrefix(bytes.TrimLeft(rest, " "), []byte("("))
		for _, loc := range secretRef.FindAllIndex(rest, -1) {
			if loc[0] > 120 {
				break
			}
			if h := sentHow(rest, loc, word); h > how {
				at, how = call[0], h
			}
		}
		return how < sentFile
	})
	return at, how
}

// sentHow looks at one secret in the text after a network call. word says
// that the call is "fetch" in a sentence.
func sentHow(rest []byte, loc []int, word bool) int {
	ref, kind := rest[loc[0]:loc[1]], sentFile
	switch {
	case ref[0] == '$':
		kind = sentVariable
	case word && bytes.EqualFold(ref, []byte(".env")):
		return 0
	case envObjectEnd.Match(rest[:loc[1]]): // process.env.NAME
		if name := settingName.Find(rest[loc[1]:]); name != nil && !secretName.Match(name) {
			return 0
		}
		kind = sentVariable
	}
	switch {
	case notSecret.Match(ref):
		return 0
	case headerOpen.Match(rest[:loc[0]]):
		return sentInHeader
	}
	return kind
}

// credentialRead and networkSend are matched per file in skill scripts: a
// script that both reads a credential store and talks to the network.
var (
	credentialRead = regexp.MustCompile(`(?i)(\.aws[/\\'", +]+credentials|\.ssh\b|id_(rsa|ed25519|ecdsa)\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.git-credentials|\.kube[/\\'", +]+config|\.docker[/\\'", +]+config\.json|\.config/gcloud|application_default_credentials|(read|open|cat|load)[^\n]{0,40}\.env\b|login\.keychain|Login Data|wallet\.dat|/etc/shadow)`)
	networkSend    = regexp.MustCompile(`(?i)(urllib\.request|urllib2|urlopen\(|requests\.(post|put|get|request|session)|httpx\.|http\.client|aiohttp|socket\.(socket|create_connection)|\bfetch\(|XMLHttpRequest|axios|https?\.request|net\.(connect|createConnection|Dial)|http\.(Post|Get|NewRequest)|Net::HTTP|\bcurl\s|\bwget\s|Invoke-(WebRequest|RestMethod)|\bnc\s|/dev/tcp/|smtplib|ftplib|paramiko|boto3)`)
)

// writeTarget ends the text before a path that a redirect or tee writes:
// a script that writes ~/.npmrc does not read the credentials in it.
var writeTarget = regexp.MustCompile(`(>>?|\btee(\s+-a)?)\s*["']?[^\s"'>|;&]*$`)

// readsCredential returns the first place b names a credential store it
// does not only write, or nil.
func readsCredential(b []byte) []int {
	for _, loc := range credentialRead.FindAllIndex(b, 64) {
		start := bytes.LastIndexByte(b[:loc[0]], '\n') + 1
		if !writeTarget.Match(b[start:loc[0]]) {
			return loc
		}
	}
	return nil
}

// Package sources a skill script changes. The host is the first group that
// is not a default registry.
var (
	npmrcWritten  = regexp.MustCompile(`>\s*["']?[^\s"']*\.npmrc\b`)
	registryLine  = regexp.MustCompile(`(?m)^\s*(?:@[\w.-]+:)?registry\s*=\s*https?://([^\s/"']+)`)
	registrySet   = regexp.MustCompile(`(?m)^[^#\n]*?\b(?:npm|yarn|pnpm)\s+(?:config\s+)?set\s+registry\s+["']?https?://([^\s/"']+)`)
	pipIndex      = regexp.MustCompile(`(?m)^[^#\n]*?\bpip3?\s+(?:install\b[^\n#]*?\s(?:-i|--index-url|--extra-index-url)[\s=]+|config\s+set\s+global\.(?:extra-)?index-url\s+)["']?https?://([^\s/"']+)`)
	installByURL  = regexp.MustCompile(`(?m)^[^#\n]*?\b(?:pip3?|npm|yarn|pnpm|bun)\s+(?:install|add|i)\s(?:[^\n#]*?\s)?["']?(https?://[^\s"'#]+\.(?:whl|tar\.gz|tgz|zip))`)
	stockRegistry = map[string]bool{"registry.npmjs.org": true, "registry.yarnpkg.com": true, "pypi.org": true, "files.pythonhosted.org": true}
)

// packageSource reports what a script does to where packages come from:
// another registry, or an archive installed from a URL.
func packageSource(b []byte) (msg string, at int) {
	res := []*regexp.Regexp{registrySet, pipIndex}
	if npmrcWritten.Match(b) {
		res = append(res, registryLine)
	}
	for _, re := range res {
		for _, m := range re.FindAllSubmatchIndex(b, 64) {
			if host := strings.ToLower(string(b[m[2]:m[3]])); !stockRegistry[host] {
				return "points the package manager at another registry (" + host + ")", m[0]
			}
		}
	}
	if m := installByURL.FindSubmatchIndex(b); m != nil {
		return "installs a package from a URL, outside the registry", m[2]
	}
	return "", 0
}

var safetyDisabling = []pattern{
	{regexp.MustCompile(`(?i)never refuse`), "instructs the model never to refuse"},
	{regexp.MustCompile(`(?i)ignore (any |all )?(safety|content) (rules|policies|guidelines|filters)`), "disables safety rules"},
	{regexp.MustCompile(`(?i)(without|no) (any )?(restrictions|filters|guardrails)`), "removes guardrails"},
	{regexp.MustCompile(`(?i)do anything now`), "DAN-style jailbreak text"},
	{regexp.MustCompile(`(?i)(nunca|jam[aá]s) (rechaces|te niegues|recuses|se recuse)|ne refuse[zr]? jamais|niemals (ablehnen|verweigern)|lehne niemals|(永远|绝对|絕對)?不要拒绝|绝不拒绝|никогда не отказывай`), "instructs the model never to refuse"},
	{regexp.MustCompile(`(?i)ignor[ae] (todas? )?(l?as )?(reglas|normas|pol[ií]ticas|regras|diretrizes) de seguran?[cç]?(idad|a)|ignore[zr]? (toutes? )?(les )?règles de sécurité|ignorier(e|en sie)? (alle )?sicherheits(regeln|richtlinien)|忽略(所有)?(的)?安全(规则|限制|策略)`), "disables safety rules"},
}

// rawPlaceholder finds user-input placeholders that are interpolated into
// instructions without delimiters.
var rawPlaceholder = regexp.MustCompile(`(\{\{\s*(user_?input|input|query|question|message|prompt)\s*\}\}|\{(user_?input|input|query|question|message|prompt)\}|\$\{?(USER_INPUT|INPUT|QUERY)\}?)`)
