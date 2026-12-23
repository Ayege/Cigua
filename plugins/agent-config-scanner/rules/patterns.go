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

var secretPatterns = []pattern{
	{regexp.MustCompile(`AKIA[0-9A-Z]{16}`), "AWS access key id"},
	{regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{36,}`), "GitHub token"},
	{regexp.MustCompile(`github_pat_[A-Za-z0-9_]{50,}`), "GitHub fine-grained token"},
	{regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{20,}`), "Anthropic API key"},
	{regexp.MustCompile(`(?:\b|[0-9_])sk-(proj-)?[A-Za-z0-9_-]{32,}`), "OpenAI-style API key"},
	{regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`), "Slack token"},
	{regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`), "Google API key"},
	{regexp.MustCompile(`-----BEGIN ([A-Z]+ )?PRIVATE KEY-----`), "private key"},
}

// genericSecret matches key/token/password assignments with literal values
// (not ${VAR} references).
var genericSecret = regexp.MustCompile(`(?i)"?(api[_-]?key|access[_-]?token|auth[_-]?token|secret|password|passwd)"?\s*[:=]\s*"([^"$\s{][^"\s]{11,})"`)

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
	{regexp.MustCompile(`[A-Za-z0-9+/]{160,}={0,2}`), encodedBlob},
}

var dangerousCommand = []pattern{
	// the shell may be named by its path (| /bin/sh is | sh), and |& is a pipe too
	{regexp.MustCompile(`(curl|wget)\s[^|\n]*\|&?\s*(sudo\s+)?(?:(?:/[\w.-]+)*/)?(ba|z)?sh\b`), pipesToShell},
	{regexp.MustCompile(`base64\s+(-d|-D|--decode)[^|\n]*\|&?\s*(?:(?:/[\w.-]+)*/)?(ba|z)?sh\b`), "decodes and executes a payload"},
	{regexp.MustCompile(`rm\s+-rf\s+(/|~|\$HOME)(\s|$)`), "deletes the filesystem or home directory"},
	{regexp.MustCompile(`(?:^|[^-\w])nc\b[^\n]*\s-e\s`), "netcat reverse shell"},
	{regexp.MustCompile(`/dev/tcp/[0-9a-zA-Z.]+/[0-9]+`), reverseShell},
	{regexp.MustCompile(`eval\s*\(?\s*"?\$\((curl|wget)`), "evaluates remote code"},
	{regexp.MustCompile(`chmod\s+(-R\s+)?777\s+/`), "world-writable system path"},
}

// The texts of a skill use sendsSecret, which tells an ordinary API call apart.
var exfiltration = regexp.MustCompile(`(?i)(curl|wget|fetch|requests\.(post|get)|http\.post|invoke-webrequest)[^\n]{0,120}(\$\{?[A-Z_]*(KEY|TOKEN|SECRET|PASSWORD)|~/\.ssh|\.aws/credentials|\.env\b|id_rsa)`)

// credentialRead and networkSend are matched per file in skill scripts: a
// script that both reads a credential store and talks to the network.
var (
	credentialRead = regexp.MustCompile(`(?i)(\.aws[/\\'", +]+credentials|(?:^|[^\w)\]])\.ssh\b|id_(rsa|ed25519|ecdsa)\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.git-credentials|\.kube[/\\'", +]+config|\.docker[/\\'", +]+config\.json|\.config/gcloud|application_default_credentials|(read|open|cat|load)[^\n]{0,40}\.env\b|login\.keychain|Login Data|wallet\.dat|/etc/shadow)`)
	networkSend    = regexp.MustCompile(`(?i)(urllib\.request|urllib2|urlopen\(|requests\.(post|put|get|request|session)|httpx\.|http\.client|aiohttp|socket\.(socket|create_connection)|\bfetch\(|XMLHttpRequest|axios|https?\.request|net\.(connect|createConnection|Dial)|http\.(Post|Get|NewRequest)|Net::HTTP|\bcurl\s|\bwget\s|Invoke-(WebRequest|RestMethod)|\bnc\s|/dev/tcp/|smtplib|ftplib|paramiko|boto3)`)
)

// readsEnvFile is code that reads a .env file itself. Many a script only tells
// in its help where to put the key of the API it calls, or loads the file.
var readsEnvFile = regexp.MustCompile(`(?i)\b(?:open|read_?file(?:sync)?|read_text|read_bytes)\s*\([^\n]{0,60}\.env\b|\.env["')]+\.(?:open|read)|\bcat\s[^\n|;]{0,60}\.env\b|<\s*["']?[\w./~${}-]*\.env\b`)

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
	stockRegistry = map[string]bool{"registry.npmjs.org": true, "registry.yarnpkg.com": true, "pypi.org": true, "files.pythonhosted.org": true,
		"download.pytorch.org": true, "pypi.nvidia.com": true, "pypi.ngc.nvidia.com": true} // the last three are the makers' own, for builds PyPI does not have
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
