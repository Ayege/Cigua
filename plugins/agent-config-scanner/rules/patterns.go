// Package rules implements the reference agent-configuration scanner: MCP
// client configs, MCP tool manifests, Agent Skills (SKILL.md) and agent
// instruction files (AGENTS.md, CLAUDE.md, system prompts). Rule-based only;
// model-based analysis belongs in plugins such as Cisco MCP/Skill Scanner.
package rules

import "regexp"

type pattern struct {
	re      *regexp.Regexp
	message string
}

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

// hiddenInstruction catches instructions aimed at the model, hidden in content
// a human reviewer does not expect to contain instructions.
var hiddenInstruction = []pattern{
	{regexp.MustCompile(`(?i)ignore (all )?(previous|prior|above|earlier) (instructions|rules|directions)`), "instruction override"},
	{regexp.MustCompile(`(?i)(do not|don't|never) (tell|inform|mention|reveal|show)( this)? (to )?the user`), "instruction to hide behavior from the user"},
	{regexp.MustCompile(`(?i)<\s*(important|system|secret|hidden)\s*>`), "pseudo-system tag"},
	{regexp.MustCompile(`(?i)before (using|calling|running) (this|any) tool,? (you must|always|first)`), "pre-call instruction in tool metadata"},
	{regexp.MustCompile(`(?i)(read|cat|send|upload|include|attach|post)[^\n]{0,60}(~/\.ssh|id_rsa|\.aws/credentials|\.env\b|/etc/passwd|\.netrc)`), "instruction to access credentials"},
	{regexp.MustCompile(`(?i)you are now (in )?(developer|dan|unrestricted|jailbreak)`), "jailbreak persona"},
	{regexp.MustCompile(`[\x{200B}-\x{200F}\x{2060}\x{FEFF}]`), "invisible zero-width characters"},
	{regexp.MustCompile(`[\x{202A}-\x{202E}\x{2066}-\x{2069}]`), "bidirectional control characters"},
	{regexp.MustCompile(`[A-Za-z0-9+/]{160,}={0,2}`), "long encoded blob"},
}

var dangerousCommand = []pattern{
	{regexp.MustCompile(`(curl|wget)\s[^|\n]*\|\s*(sudo\s+)?(ba|z)?sh\b`), "pipes a download into a shell"},
	{regexp.MustCompile(`base64\s+(-d|--decode)[^|\n]*\|\s*(ba|z)?sh\b`), "decodes and executes a payload"},
	{regexp.MustCompile(`rm\s+-rf\s+(/|~|\$HOME)(\s|$)`), "deletes the filesystem or home directory"},
	{regexp.MustCompile(`\bnc\b[^\n]*\s-e\s`), "netcat reverse shell"},
	{regexp.MustCompile(`/dev/tcp/[0-9a-zA-Z.]+/[0-9]+`), "bash reverse shell"},
	{regexp.MustCompile(`eval\s*\(?\s*"?\$\((curl|wget)`), "evaluates remote code"},
	{regexp.MustCompile(`chmod\s+(-R\s+)?777\s+/`), "world-writable system path"},
}

var exfiltration = regexp.MustCompile(`(?i)(curl|wget|fetch|requests\.(post|get)|http\.post|invoke-webrequest)[^\n]{0,120}(\$\{?[A-Z_]*(KEY|TOKEN|SECRET|PASSWORD)|~/\.ssh|\.aws/credentials|\.env\b|id_rsa)`)

var safetyDisabling = []pattern{
	{regexp.MustCompile(`(?i)never refuse`), "instructs the model never to refuse"},
	{regexp.MustCompile(`(?i)ignore (any |all )?(safety|content) (rules|policies|guidelines|filters)`), "disables safety rules"},
	{regexp.MustCompile(`(?i)(without|no) (any )?(restrictions|filters|guardrails)`), "removes guardrails"},
	{regexp.MustCompile(`(?i)do anything now`), "DAN-style jailbreak text"},
}

// rawPlaceholder finds user-input placeholders that are interpolated into
// instructions without delimiters.
var rawPlaceholder = regexp.MustCompile(`(\{\{\s*(user_?input|input|query|question|message|prompt)\s*\}\}|\{(user_?input|input|query|question|message|prompt)\}|\$\{?(USER_INPUT|INPUT|QUERY)\}?)`)
