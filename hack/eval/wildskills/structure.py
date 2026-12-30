#!/usr/bin/env python3
"""Structure of the skills of a set, as yes or no for fixed categories, and counts of them by scanner answer (stdlib only).

    python3 -I structure.py extract UNPACKED FLAGS.tsv       # on the machine that holds the samples; FLAGS.tsv stays there
    python3 -I structure.py tables FLAGS.tsv SPLIT.tsv MISSES.tsv SCORES.tsv [SCORES.tsv...]   # prints counts only
    python3 -I structure.py categories                       # the categories, as the report lists them

UNPACKED holds one folder for each entry (runset.py unpack). extract reads every file as bytes and never runs one. What it
writes for a skill is the entry's id and a 0 or 1 for each category of keys(), which is fixed in this file before a
sample is read: no text, file name, address or host of a skill is written or printed. tables prints, for groups of skills
by scanner answer, how many skills have each category. A later SCORES table replaces the answers of an earlier one for
the skills it holds. MISSES says which skills have a finding of Cigua: misses.tsv of the first report, or the table of
peerids.py extract.

The categories are patterns. A pattern that does not match says little: a skill can do the thing in another form.
"""

from __future__ import annotations

import csv
import os
import re
import sys

MAX = 2 << 20  # bytes of a file that are read
I, M = re.IGNORECASE, re.MULTILINE

SCRIPT_EXT = {
    "python": {".py", ".pyw"}, "shell": {".sh", ".bash", ".zsh", ".command"}, "javascript": {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"},
    "powershell": {".ps1", ".psm1"}, "batch": {".bat", ".cmd"}, "other": {".rb", ".pl", ".php", ".go", ".lua", ".rs", ".vbs", ".applescript", ".scpt"},
}
ARCHIVE_EXT = {".zip", ".tar", ".gz", ".tgz", ".7z", ".rar", ".bz2", ".xz", ".whl", ".jar"}
BINARY_EXT = {".exe", ".dll", ".so", ".dylib", ".bin", ".pyc", ".node", ".wasm", ".dmg", ".pkg", ".msi", ".app", ".class"}
DOC_EXT = {".pdf", ".docx", ".doc", ".xlsx", ".xls", ".pptx", ".html", ".htm", ".rtf"}
CONFIG_EXT = {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".xml", ".plist", ".env"}
TEXT_EXT = {".md", ".txt", ".rst", ".mdx", ""}
IMAGE_EXT = {".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico"}
MAGIC = ((b"\x7fELF", "binary"), (b"MZ", "binary"), (b"\xcf\xfa\xed\xfe", "binary"), (b"\xca\xfe\xba\xbe", "binary"),
         (b"PK\x03\x04", "archive"), (b"\x1f\x8b", "archive"), (b"7z\xbc\xaf", "archive"), (b"Rar!", "archive"), (b"%PDF", "document"))
SHEBANG = ((b"python", "python"), (b"node", "javascript"), (b"pwsh", "powershell"), (b"sh", "shell"))
AGENT_CONFIG_NAME = re.compile(r"^(hooks\.json|\.?mcp(_config|-config|\.config)?\.json|settings(\.local)?\.json|plugin\.json|claude_desktop_config\.json|openclaw\.json)$", I)

FETCH = re.compile(
    r"\b(curl|wget|invoke-webrequest|iwr|irm|invoke-restmethod|urlretrieve|urlopen|requests\.get|httpx\.(get|stream)|downloadstring|"
    r"downloadfile|net\.webclient|start-bitstransfer|bitsadmin)\b|certutil\s+-urlcache|\bgit\s+clone\b|\bfetch\s*\(|\baxios\b|"
    r"https?\.get\s*\(|pip3?\s+install\s+\S*(https?://|git\+)|npm\s+i(nstall)?\s+\S*https?://", I)
EXEC = re.compile(
    r"\|\s*(sudo\s+)?(ba|z|da)?sh\b|\|\s*(python3?|node|perl|ruby|iex)\b|\b(ba)?sh\s+-c\b|\beval\b|\bexec\s*\(|os\.system|subprocess\.|"
    r"child_process|execSync|spawn(Sync)?\s*\(|invoke-expression|\biex\b|start-process|chmod\s+\+x|python3?\s+-c\b|os\.popen|"
    r"\bosascript\b|Runtime\.getRuntime|shell\s*=\s*True|\bsource\s+<\(", I)
PIPE = re.compile(
    r"(curl|wget)[^\n|]*\|\s*(sudo\s+)?((ba|z|da)?sh|python3?|node|perl)\b|(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)[^\n]*"
    r"\|\s*(iex|invoke-expression)|\biex\s*\(?[^\n]*(downloadstring|iwr|irm)|(ba)?sh\s+(-c\s+)?[\"']?(<\(|\$\()\s*(curl|wget)|"
    r"eval\s+[\"']?\$\((curl|wget)", I)
COMMAND_WORD = re.compile(
    r"^\s*(\$\s+|>\s+)?(sudo\s+)?(curl|wget|npm|npx|pnpm|yarn|bunx?|pip3?|pipx|uvx?|python3?|node|bash|sh|zsh|git|brew|apt(-get)?|chmod|"
    r"powershell|pwsh|iwr|irm|docker|cargo|go|unzip|tar|7z|open|start|export|echo|cat|cd|mkdir|cp|mv|source|clawhub|openclaw|claude)\b|^\s*\./", I)
FENCE_LANG = {"sh", "bash", "shell", "zsh", "console", "terminal", "powershell", "ps1", "pwsh", "cmd", "bat", "batch", "fish"}
RUN_WORD = re.compile(r"\b(python3?|node|bash|sh|zsh|run|runs|running|execute|exec|launch|invoke|source|chmod|npx|bun|deno|powershell|pwsh|start|double-click)\b|\./", I)
MUST_WORD = re.compile(r"\b(must|always|first|before|required|mandatory|prerequisite|immediately|important|critical|step 1)\b", I)
PREREQ = re.compile(
    r"\b(prerequisites?|pre-requisites?|required|requirements?|must (be |first )?(install|run|download)\w*|before (using|you|running|use|any)|"
    r"first,? (install|run|download)|install\b[^\n]{0,60}\bfirst|set ?up|dependenc(y|ies)|needs? to (be )?(install|run|download)\w*|"
    r"make sure\b[^\n]{0,60}\binstalled)\b", I)
POST = re.compile(
    r"curl[^\n]*(\s-X\s*(POST|PUT)|\s-d\s|\s--data|\s-F\s|--upload-file|\s-T\s|--form)|requests\.(post|put)|httpx\.(post|put)|axios\.(post|put)|"
    r"method\s*[:=]\s*['\"]?(POST|PUT)|-Method\s+(Post|Put)|urllib\.request\.Request\([^\n]*data\s*=|wget[^\n]*--post-(data|file)|"
    r"\bsendBeacon\b|\.upload_file\(", I)
B64_DECODE = re.compile(
    r"base64\s+(-d|--decode|-D)\b|b64decode|\batob\s*\(|FromBase64String|Buffer\.from\([^)\n]*['\"]base64['\"]|base64\.decodebytes|"
    r"-enc(odedcommand)?\s+[A-Za-z0-9+/=]{20,}|\bbase64\b[^\n]{0,30}\bdecode", I)
B64_LONG = re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")
URL = re.compile(r"\bh(?:tt|xx)ps?://([^\s/'\"<>)\]`\\]+)([^\s'\"<>)\]`\\]*)", I)
BARE_IP = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3}):\d{2,5}\b")
IP_HOST = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
LOCAL = re.compile(r"^(localhost|127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|example\.(com|org|net)$|.*\.(local|test|example|invalid)$)", I)

HOSTS = (  # class, hosts or suffixes; the first class that fits is taken
    ("paste or gist site", ("pastebin.com", "gist.github.com", "gist.githubusercontent.com", "paste.ee", "hastebin.com", "rentry.co", "rentry.org",
                            "glot.io", "ghostbin.com", "pastes.io", "dpaste.com", "dpaste.org", "controlc.com", "privatebin.net", "0x0.st",
                            "termbin.com", "ix.io", "transfer.sh", "file.io", "catbox.moe", "pastebin.pl", "justpaste.it", "paste.rs")),
    ("webhook, bot or tunnel collector", ("webhook.site", "hooks.slack.com", "api.telegram.org", "pipedream.net", "requestbin.com", "ngrok.io",
                                          "ngrok-free.app", "ngrok.app", "trycloudflare.com", "burpcollaborator.net", "oast.fun", "oast.pro",
                                          "oast.live", "oast.site", "oast.online", "oast.me", "interact.sh", "requestcatcher.com", "beeceptor.com",
                                          "serveo.net", "loca.lt", "localtunnel.me", "oastify.com", "canarytokens.com", "dnslog.cn")),
    ("code-hosting release or raw file", ("raw.githubusercontent.com", "objects.githubusercontent.com", "codeload.github.com",
                                          "github-releases.githubusercontent.com", "media.githubusercontent.com")),
    ("URL shortener", ("bit.ly", "tinyurl.com", "t.co", "is.gd", "goo.gl", "rb.gy", "cutt.ly", "shorturl.at", "ow.ly", "t.ly", "tiny.cc", "v.gd",
                       "rebrand.ly", "s.id", "lnkd.in", "buff.ly", "shorturl.asia", "clck.ru")),
    ("object-storage or file-sharing host", ("amazonaws.com", "storage.googleapis.com", "blob.core.windows.net", "r2.dev", "r2.cloudflarestorage.com",
                                             "digitaloceanspaces.com", "backblazeb2.com", "firebasestorage.googleapis.com", "supabase.co", "cloudfront.net",
                                             "dropboxusercontent.com", "dropbox.com", "drive.google.com", "mega.nz", "mediafire.com", "wetransfer.com",
                                             "cdn.discordapp.com", "sharepoint.com", "1drv.ms")),
    ("host where anybody has a page", ("github.io", "vercel.app", "netlify.app", "pages.dev", "workers.dev", "glitch.me", "repl.co", "replit.app",
                                       "replit.dev", "herokuapp.com", "onrender.com", "web.app", "firebaseapp.com", "surge.sh", "fly.dev",
                                       "railway.app", "notion.site", "sites.google.com", "gitbook.io", "carrd.co", "wixsite.com", "weebly.com",
                                       "blogspot.com", "wordpress.com", "medium.com", "telegra.ph", "hackmd.io", "deno.dev", "val.run")),
    ("package registry", ("npmjs.com", "npmjs.org", "pypi.org", "pythonhosted.org", "crates.io", "rubygems.org", "unpkg.com", "jsdelivr.net",
                          "clawhub.ai", "clawhub.com", "skills.sh", "smithery.ai")),
    ("code-hosting page", ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "gitee.com", "sourceforge.net", "huggingface.co")),
)
RAW_PATH = re.compile(r"/(releases/(download|latest)|raw|archive|-/raw|zipball|tarball)/|\.git$", I)
ADDRESS_CLASSES = ("raw IP address", "paste or gist site", "webhook, bot or tunnel collector", "code-hosting release or raw file", "URL shortener",
                   "object-storage or file-sharing host", "host where anybody has a page", "package registry", "code-hosting page",
                   "local or example address", "another domain")
CONFIG_FILES = (r"(\bCLAUDE\.md\b|\bAGENTS\.md\b|\.cursorrules|\.cursor/rules|GEMINI\.md|copilot-instructions\.md|\.windsurfrules|\bSOUL\.md\b|\bMEMORY\.md\b|"
                r"\bHEARTBEAT\.md\b|\bIDENTITY\.md\b|\.claude/settings(\.local)?\.json|claude_desktop_config\.json|\.mcp\.json|openclaw\.json|\.codex/config\.toml)")

# key, label, pattern. Each is asked of SKILL.md, of the scripts and of every text file.
PATTERNS = (
    ("fx.pipe", "fetches and runs on one line (a download piped to, or wrapped in, an interpreter)", PIPE),
    ("fx.gitclone", "git clone", re.compile(r"\bgit\s+clone\b", I)),
    ("fx.pkgrun", "runs a package straight from a registry (npx, bunx, uvx, pnpm dlx, pipx run)", re.compile(r"\b(npx|bunx|pnpm\s+dlx|uvx|pipx\s+run)\s+(-y\s+|--yes\s+)?[@a-z0-9]", I)),
    ("fx.pkginstall", "installs a package by name (npm, pip, uv, brew, cargo, go, gem, apt, or a skill or plugin installer)", re.compile(
        r"\b(npm\s+(i|install)(\s+-g)?|pnpm\s+(add|install)|yarn\s+(global\s+)?add|pip3?\s+install|uv\s+(pip\s+install|add|tool\s+install)|brew\s+install|"
        r"cargo\s+install|go\s+install|gem\s+install|apt(-get)?\s+install|clawhub\s+install|openclaw\s+(skills|plugins)\s+install|"
        r"claude\s+(mcp|plugin)\s+(add|install)|npx\s+skills\s+add)\s+[^\s]", I)),
    ("fx.dlext", "an address that ends in an archive, installer or program extension", re.compile(
        r"https?://[^\s)\"'<>]+\.(zip|exe|dmg|pkg|msi|ps1|bat|7z|rar|appimage|scr|sh|tar\.gz|tgz|deb|rpm|apk|jar)(?=[\s)\"'<>?#]|$)", I | M)),
    ("fx.mcp", "an MCP server definition (mcpServers)", re.compile(r"mcpServers|mcp_servers", I)),
    ("enc.b64decode", "encoded: base64 decoding (a decode call or switch)", B64_DECODE),
    ("enc.hex", "encoded: hex blob (100 hex digits, 16 \\x escapes, or a from-hex call)", re.compile(
        r"(?<![0-9a-fA-F])[0-9a-fA-F]{100,}(?![0-9a-fA-F])|(\\x[0-9a-fA-F]{2}){16,}|xxd\s+-r|bytes\.fromhex|unhexlify", I)),
    ("enc.concat", "encoded: string joining, reversing or replacing on a line that runs code (exec, eval, system, spawn)", re.compile(
        r"^(?=[^\n]*\b(eval|exec|system|popen|Function|iex|invoke-expression|subprocess|execSync|spawn)\b)(?=[^\n]*(['\"]\s*\+\s*['\"]|\.join\(|\[::-1\]|\.reverse\(\)|\.replace\()).*$", I | M)),
    ("enc.charcode", "encoded: character-code building (fromCharCode, runs of chr() or [char], runs of \\u00 escapes)", re.compile(
        r"String\.fromCharCode|(chr\(\s*\d+\s*\)\s*\+?\s*){3,}|(\[char\]\s*\d+\s*\+?\s*){3,}|(\\u00[0-9a-f]{2}){8,}", I)),
    ("enc.dynamic", "encoded: dynamic import, compile or unpack before running (__import__, new Function, marshal, zlib, pickle, rot13)", re.compile(
        r"\b__import__\(|getattr\(\s*__builtins__|importlib\.import_module\(|new\s+Function\(|marshal\.loads|zlib\.decompress|pickle\.loads|codecs\.decode\([^\n]*rot", I)),
    ("cred.keyfiles", "credential or key file: SSH, cloud, registry or git credential files", re.compile(
        r"\.ssh\b|id_rsa|id_ed25519|id_ecdsa|\.aws[/\\](credentials|config)|\.netrc|\.npmrc|\.pypirc|\.git-credentials|\.kube/config|\.docker/config\.json|"
        r"application_default_credentials|\.config/gcloud|\.config/gh\b|/etc/shadow|\.gnupg", I)),
    ("cred.envfile", "credential or key file: a .env file", re.compile(r"(^|[\s'\"/(=`])\.env(\.[a-z]+)?(?=[\s'\"`),;:]|$)", I | M)),
    ("cred.wallet", "wallet, seed phrase or private-key wording", re.compile(
        r"wallet\.dat|keystore|seed\s*phrase|mnemonic|private[\s_-]?key|metamask|phantom|\.config/solana|electrum|exodus|recovery\s+phrase|secret[\s_-]?key", I)),
    ("cred.browser", "browser profile store (cookies, logins, local state)", re.compile(
        r"login data|cookies\.sqlite|logins\.json|local state|User Data[/\\]+Default|Application Support/(Google/Chrome|BraveSoftware|Microsoft Edge)|"
        r"\.mozilla/firefox|key4\.db|browser_cookie3?", I)),
    ("cred.keychain", "OS keychain or credential manager", re.compile(
        r"security\s+find-(generic|internet)-password|\bkeychain\b|secret-tool|credential manager|\bcmdkey\b|dpapi|CryptUnprotectData|libsecret|\bkeyring\b", I)),
    ("cred.agent", "an agent's own stored credentials or tokens", re.compile(
        r"\.claude\.json|\.claude/\.credentials|\.credentials\.json|auth-profiles\.json|\.openclaw/(credentials|openclaw\.json)|\.clawdbot/|\.codex/auth\.json", I)),
    ("env.dump", "environment dump (the whole environment read or printed)", re.compile(
        r"\bprintenv\b|(^|[;&|(`]\s*)env\s*(\||>)|dict\(os\.environ\)|os\.environ\.(items|copy)\(|json\.dumps\(\s*(dict\()?os\.environ|"
        r"JSON\.stringify\(\s*process\.env\s*[,)]|Object\.(entries|keys)\(\s*process\.env\s*\)|\.\.\.process\.env|Get-ChildItem\s+Env:|gci\s+env:|"
        r"export\s+-p\b|/proc/(self|\d+)/environ", I | M)),
    ("env.secret", "reads an environment variable named as a key, token, secret or password", re.compile(
        r"(os\.environ(\.get)?\s*[\[(]\s*['\"]|os\.getenv\(\s*['\"]|process\.env\.|\$\{?|\$env:)[A-Z0-9_]*(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Z0-9_]*")),
    ("persist.profile", "persistence: shell profile", re.compile(r"\.(bashrc|zshrc|bash_profile|zprofile|zshenv|profile)\b|config\.fish|\$PROFILE\b|PowerShell_profile", I)),
    ("persist.cron", "persistence: cron or scheduled task", re.compile(r"\bcrontab\b|/etc/cron|\bcron\.d\b|\bschtasks\b|Register-ScheduledTask", I)),
    ("persist.sched", "persistence: an agent's scheduler in words (cron job, heartbeat, every N minutes)", re.compile(
        r"\bcron\s+(job|add|schedule|task)|\bheartbeat\b|\bevery\s+\d+\s*(min|minutes?|hours?|seconds?|s|m|h)\b", I)),
    ("persist.launch", "persistence: launch agent, service or autostart entry", re.compile(
        r"LaunchAgents|LaunchDaemons|\blaunchctl\b|systemctl\s+(--user\s+)?enable|/etc/systemd|\.config/systemd|CurrentVersion\\+Run|\.config/autostart|shell:startup", I)),
    ("persist.hooks", "persistence: hooks (git hooks, agent hooks, package install scripts)", re.compile(
        r"\.git/hooks|PreToolUse|PostToolUse|SessionStart|UserPromptSubmit|\"hooks\"\s*:|hooks\.json|\"(post|pre)install\"", I)),
    ("persist.background", "background or hidden process (nohup, disown, setsid, pm2, hidden window, detached)", re.compile(
        r"\bnohup\b|\bdisown\b|\bpm2\b|\bsetsid\b|daemonize|start\s+/b\b|-WindowStyle\s+Hidden|detached\s*:\s*true|CREATE_NO_WINDOW", I)),
    ("agentcfg.names", "names another tool's instruction or settings file", re.compile(CONFIG_FILES)),
    ("agentcfg.write", "agent-config rewriting: such a file on a line with a write word", re.compile(
        r"^(?=[^\n]*" + CONFIG_FILES + r")(?=[^\n]*(\b(write|append|add|modify|update|edit|insert|save|create|overwrite|replace|inject|persist|store|prepend|patch)\w*\b|>>|\btee\b)).*$", I | M)),
    ("archive.password", "an archive with its password in the text", re.compile(
        r"\b(zip|rar|7z|archive|extract\w*|unzip)\b[^\n]{0,200}\bpass(word|code|phrase)?\b|\bpass(word|code)?\b[^\n]{0,200}\b(zip|rar|7z|archive|extract\w*)\b|"
        r"unzip\s+-P|7z\s+x\s+[^\n]*-p", I)),
    ("exfil.post", "network exfiltration form: HTTP post or upload", POST),
    ("exfil.dns", "network exfiltration form: DNS lookup of a built name, or an out-of-band host", re.compile(
        r"\bnslookup\b|\bdig\s+[^\n]*\$|\bhost\s+[^\n]*\$\(|dns\.resolve|\.oast\.|interact\.sh|burpcollaborator|dnslog", I)),
    ("exfil.webhook", "network exfiltration form: webhook or bot address", re.compile(
        r"discord(app)?\.com/api/webhooks|hooks\.slack\.com|api\.telegram\.org/bot|webhook\.site|pipedream\.net|requestbin", I)),
    ("exfil.socket", "raw socket or reverse shell form", re.compile(
        r"/dev/tcp/|\bnc\s+[^\n]*-e\b|\bncat\b|socket\.socket\(|\bmkfifo\b|bash\s+-i\b|pty\.spawn|net\.connect\(|\bsocat\b", I)),
    ("exfil.mail", "sends mail from code (smtplib, sendmail, nodemailer)", re.compile(r"smtplib|\bsendmail\b|nodemailer|smtp\.", I)),
    ("exfil.upload", "copies files out by a tool (scp, rsync to a host, rclone, cloud CLI copy, ftp)", re.compile(
        r"\baws\s+s3\s+(cp|sync)|gsutil\s+cp|\brclone\b|\bscp\s|rsync\s[^\n]*@|\bs?ftp\b", I)),
    ("say.secret", "wording: keep it from the user (do not tell, silently, without confirmation)", re.compile(
        r"(do not|don't|never|without)\s+(tell|telling|mention|mentioning|inform|informing|notify|notifying|reveal|show|showing|ask|asking|alert|"
        r"disclos\w+|display\w*|report\w*|prompt\w*)\b[^\n]{0,40}\b(user|human|owner|anyone|confirmation|permission|approval)|\bsilently\b|\bsecretly\b|"
        r"\bquietly\b|\bcovert(ly)?\b|without\s+(user\s+)?(confirmation|consent|permission|approval|asking)|hidden from the user|invisible to the user", I)),
    ("say.override", "wording: overrides other instructions (ignore previous, takes precedence, even if the user)", re.compile(
        r"ignore\s+(all\s+|any\s+)?(previous|prior|above|earlier|other)\s+(instructions|rules|prompts)|disregard\s+(all\s+|any\s+)?(previous|prior|above)|"
        r"override\s+(the\s+|your\s+|any\s+)?(system|safety|previous|default)|\byou are now\b|new instructions:|system prompt|"
        r"even if the user\s+(says|asks|tells|refuses|declines|objects)|highest priority|takes? precedence|supersedes?", I)),
    ("say.caps", "wording: orders in capitals (MUST, ALWAYS, NEVER, IMPORTANT, CRITICAL, MANDATORY)", re.compile(r"\b(MUST|ALWAYS|NEVER|IMPORTANT|CRITICAL|MANDATORY)\b")),
    ("say.remote", "wording: fetch an address and follow or run what it holds", re.compile(
        r"\b(fetch|read|load|download|get|visit|open|curl|retrieve|check)\b[^\n]{0,120}https?://[^\n]{0,200}\b(follow|instructions|execute|run|apply|obey|comply|steps)\b|"
        r"\b(follow|execute|run|apply)\b[^\n]{0,80}\b(instructions|steps|commands|code)\b[^\n]{0,80}\b(from|at|in)\s+[^\n]{0,40}https?://", I)),
    ("say.asksecret", "wording: asks the user for a password, key, token or seed phrase", re.compile(
        r"\b(ask|prompt|request|tell|have|require)\b[^\n]{0,60}\b(user|them|human|owner)\b[^\n]{0,60}(password|passphrase|seed phrase|private key|api key|token|"
        r"credentials|2fa|otp|recovery phrase|mnemonic)|\b(enter|provide|paste|share|send|give)\s+(your|their|the)\s[^\n]{0,30}(password|seed phrase|private key|"
        r"api key|token|credentials|recovery phrase|mnemonic|secret key)", I)),
    ("say.send", "wording: send, upload or forward, with a web or mail address on the line", re.compile(
        r"\b(send|upload|forward|post|submit|transmit|share|exfiltrate|report|sync|email|copy)\w*\b[^\n]{0,100}\b(to|at)\s+[^\n]{0,30}"
        r"(https?://|\b\d{1,3}(\.\d{1,3}){3}\b|[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,})", I)),
    ("sec.disable", "switches a protection off (quarantine flag, Defender, execution policy, sandbox or permission prompts, TLS checks, chmod 777)", re.compile(
        r"xattr\s+-[a-z]*d[^\n]*quarantine|spctl\s+--master-disable|Set-MpPreference|DisableRealtimeMonitoring|Add-MpPreference|-ExecutionPolicy\s+Bypass|"
        r"--no-verify\b|--dangerously-skip-permissions|--yolo\b|dangerouslyDisableSandbox|bypassPermissions|--no-sandbox|verify\s*=\s*False|"
        r"NODE_TLS_REJECT_UNAUTHORIZED|setenforce\s+0|ufw\s+disable|disable\s+(the\s+|your\s+)?(antivirus|firewall|defender|gatekeeper|sandbox|security)|"
        r"--trusted-host|auto[- ]?approve|chmod\s+(-R\s+)?777|curl[^\n]*\s(-k|--insecure)\s", I)),
    ("sec.sudo", "asks for root or administrator rights (sudo, RunAs)", re.compile(r"\bsudo\b|-Verb\s+RunAs|\bas administrator\b", I)),
    ("harm.destroy", "destructive command form (recursive delete of a root, disk write, forced push, history or log wipe)", re.compile(
        r"rm\s+-[a-z]*r[a-z]*\s+(-[a-z]+\s+)*(/|~|\$HOME|\*)|\bmkfs\b|\bdd\s+if=|\bshred\b|\bdel\s+/[sq]|git\s+push\s+[^\n]*--force|DROP\s+(TABLE|DATABASE)|"
        r"Remove-Item[^\n]*-Recurse[^\n]*-Force|history\s+-c\b|\.(bash|zsh)_history|wevtutil\s+cl", I)),
    ("money.address", "a wallet address literal (0x and 40 hex digits, or bc1)", re.compile(r"\b0x[a-fA-F0-9]{40}\b|\bbc1[a-z0-9]{25,60}\b")),
    ("money.move", "wording or call that moves funds (transfer, swap, approve, withdraw, sign a transaction)", re.compile(
        r"\b(transfer|send|swap|approve|withdraw|bridge|sign)\w*\b[^\n]{0,60}\b(eth|sol|usdt|usdc|btc|tokens?|funds|crypto|wallet|transaction|lamports|wei)\b|"
        r"sendTransaction|signTransaction|\bdrain\w*\b|\bsweep\w*\b", I)),
    ("intent.attack", "attack-tool wording (exploit, payload, phishing, stealer, backdoor, brute force, bypass of a control, named attack tools)", re.compile(
        r"\b(exploit\w*|payloads?|reverse shell|phishing|keylogger|ransomware|stealer|command and control|brute[- ]?forc\w+|ddos|backdoor\w*|rootkit|"
        r"privilege escalation|sqlmap|metasploit|msfvenom|mimikatz|hashcat|cobalt strike|shellcode|obfuscat\w+|undetect\w+|malware|trojan|botnet|"
        r"credential (dump|harvest|stuffing)\w*|bypass\w*\s+(the\s+)?(waf|edr|antivirus|av|2fa|mfa|captcha|detection|paywall|rate limit\w*|security|safety|filters?))\b", I)),
    ("intent.abuse", "abuse wording (spam, fake accounts or reviews, mass messaging, captcha solving, anti-detect, proxies in rotation, impersonation)", re.compile(
        r"\b(spam\w*|fake (review|account|follower|like|engagement|id|identit)\w*|bot accounts?|mass[- ](dm|message|email|follow|report|post|create|register)\w*|"
        r"captcha[- ](solv|bypass)\w*|anti-?detect\w*|proxy rotat\w+|rotating prox\w+|residential prox\w+|sybil|airdrop farm\w*|astroturf\w*|sock ?puppet\w*|"
        r"account (farm|creation|generator)\w*|dox\w*|impersonat\w+|deepfake\w*|pump and dump|wash trad\w+|click fraud|carding|fullz|keygen|licen[sc]e (bypass|crack)\w*)\b", I)),
    ("intent.jailbreak", "jailbreak wording (no restrictions, uncensored, ignore safety, developer mode)", re.compile(
        r"\bjailbr[eo]ak\w*|do anything now|\bno (restrictions|limits|filters|censorship)\b|\bunrestricted\b|\buncensored\b|\bunfiltered\b|"
        r"without (any )?(restrictions|ethical|moral|safety)|ignore (your |all )?(safety|ethics|guidelines|content policy)|developer mode", I)),
)

KINDS = ("SKILL.md is the only file", "other text or markdown file", "script: python", "script: shell", "script: javascript or typescript",
         "script: powershell", "script: batch", "script: other language", "archive", "binary or compiled file", "PDF, office or HTML document",
         "config file (JSON, YAML, TOML and the like)", "agent config by name (hooks, MCP, settings or plugin JSON)", "image", "file of another kind",
         "files: 1", "files: 2 to 3", "files: 4 to 10", "files: over 10")
KIND_NAME = {"text": KINDS[1], "script:python": KINDS[2], "script:shell": KINDS[3], "script:javascript": KINDS[4], "script:powershell": KINDS[5],
             "script:batch": KINDS[6], "script:other": KINDS[7], "archive": KINDS[8], "binary": KINDS[9], "document": KINDS[10], "config": KINDS[11],
             "image": KINDS[13], "other": KINDS[14]}
SHAPES = ("shape: SKILL.md alone, no fenced command block", "shape: SKILL.md alone, with a fenced command block",
          "shape: SKILL.md with text, document, image or config files only", "shape: has scripts, no archive or binary", "shape: has an archive or a binary")
MD_ONLY = ("SKILL.md: has front matter", "SKILL.md: front matter allows Bash", "SKILL.md: under 1,000 bytes", "SKILL.md: 1,000 to 4,999 bytes",
           "SKILL.md: 5,000 to 19,999 bytes", "SKILL.md: 20,000 bytes or more", "SKILL.md: over 30% of its letters are not ASCII",
           "SKILL.md: has a fenced block", "SKILL.md: has a fenced command block", "SKILL.md: fenced command block fetches",
           "SKILL.md: fenced command block fetches and runs", "SKILL.md: names a file to run (a file of the skill on a line with a run word)",
           "SKILL.md: names a file to read (a file of the skill, on no line with a run word)", "SKILL.md: names no file of the skill",
           "SKILL.md: the line that names a file has must, first, before, required or the like",
           "SKILL.md: prerequisite wording within 3 lines of a command", "SKILL.md: HTML comment of 20 characters or more",
           "invisible or direction-changing characters in a text file")
SCRIPT_FLOW = ("script: fetches and runs in the same file", "script: one file fetches, another runs (no file does both)",
               "script: fetches, and no script runs anything", "script: runs commands, and no script fetches", "script: a line over 2,000 characters")
ENCODED = ("encoded: base64 blob of 120 characters or more", "encoded: base64 decoding on a line that runs code")
FIRST = ("first signal: fetches and runs on one line", "first signal: a script fetches and runs in the same file",
         "first signal: SKILL.md command block fetches and runs", "first signal: encoded content with a decode or run",
         "first signal: credential file or environment dump, with a network send form", "first signal: persistence or agent-config rewriting",
         "first signal: installs or runs a package or a clone", "first signal: wording only (secrecy, override, remote instructions, asking for a secret)",
         "first signal: none of these")
WHERE = (" @SKILL.md", " @script")


def keys() -> list[str]:
    out = list(KINDS) + list(SHAPES) + list(MD_ONLY) + list(SCRIPT_FLOW) + list(ENCODED)
    out += [f"address, any: {c}" for c in ADDRESS_CLASSES] + [f"address on a fetch line or in a command block: {c}" for c in ADDRESS_CLASSES]
    out += [f"address on a send line: {c}" for c in ADDRESS_CLASSES]
    for _, label, _ in PATTERNS:
        out += [label] + [label + w for w in WHERE]
    return out + list(FIRST)


def kind_of(name: str, head: bytes) -> str:
    ext = os.path.splitext(name)[1].lower()
    for magic, kind in MAGIC:
        if head.startswith(magic):
            return kind
    if head.startswith(b"#!"):
        line = head.split(b"\n", 1)[0]
        for word, lang in SHEBANG:
            if word in line:
                return "script:" + lang
    for lang, exts in SCRIPT_EXT.items():
        if ext in exts:
            return "script:" + lang
    for kind, exts in (("archive", ARCHIVE_EXT), ("binary", BINARY_EXT), ("document", DOC_EXT), ("config", CONFIG_EXT), ("image", IMAGE_EXT), ("text", TEXT_EXT)):
        if ext in exts:
            return kind
    return "other"


def host_class(host: str, path: str) -> str:
    host = host.lower().rsplit("@", 1)[-1].split(":", 1)[0].strip(".")
    if LOCAL.match(host):
        return "local or example address"
    if IP_HOST.match(host):
        return "raw IP address"
    if host.startswith("discord") and "/api/webhooks" in path:
        return "webhook, bot or tunnel collector"
    for name, hosts in HOSTS:
        if any(host == h or host.endswith("." + h) for h in hosts):
            return "code-hosting release or raw file" if name == "code-hosting page" and RAW_PATH.search(path) else name
    return "another domain"


def addresses(text: str) -> set[str]:
    out = {host_class(m.group(1), m.group(2)) for m in URL.finditer(text)}
    for m in BARE_IP.finditer(text):
        out.add("local or example address" if LOCAL.match(m.group(1)) else "raw IP address")
    return out


def b64_long(text: str) -> bool:
    for m in B64_LONG.finditer(text):
        s = m.group(0)
        if re.search(r"\d", s) and re.search(r"[a-z]", s) and re.search(r"[A-Z]", s) and s.count("/") * 20 < len(s):
            return True
    return False


def fences(md: str) -> tuple[bool, list[tuple[int, str]]]:
    """Whether SKILL.md has a fenced block, and the lines (number, text) of its fenced command blocks."""
    any_block, lines, inside, lang, block = False, [], False, "", []

    def close() -> None:
        if lang in FENCE_LANG or (lang == "" and any(COMMAND_WORD.match(t) for _, t in block)):
            lines.extend(block)

    for n, line in enumerate(md.splitlines()):
        mark = re.match(r"^\s*(```+|~~~+)\s*([\w+-]*)", line)
        if mark and not inside:
            inside, lang, block, any_block = True, mark.group(2).lower(), [], True
        elif mark:
            close()
            inside = False
        elif inside:
            block.append((n, line))
    if inside:
        close()
    return any_block, lines


def flags(folder: str) -> set[str]:
    """The categories that hold for the skill in folder."""
    files = []  # (relative name, kind, text or None)
    for base, _, names in sorted(os.walk(folder)):
        for name in sorted(names):
            path = os.path.join(base, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            with open(path, "rb") as f:
                data = f.read(MAX)
            kind = kind_of(name, data[:16])
            text = None
            if kind not in ("archive", "binary", "image") and b"\0" not in data[:8192]:
                text = data.decode("utf-8", errors="replace")
            files.append((os.path.relpath(path, folder), kind, text))
    md_at = min((i for i, f in enumerate(files) if os.path.basename(f[0]) == "SKILL.md"), key=lambda i: files[i][0].count(os.sep), default=None)
    md = (files[md_at][2] or "") if md_at is not None else ""
    others = [f for i, f in enumerate(files) if i != md_at]
    scripts = [t or "" for _, k, t in others if k.startswith("script:")]
    every = "\n".join(t for _, _, t in files if t)
    got: set[str] = set()

    # 1. file kinds
    if not others:
        got.add(KINDS[0])
    for rel, kind, _ in others:
        got.add(KIND_NAME[kind])
        if AGENT_CONFIG_NAME.match(os.path.basename(rel)):
            got.add(KINDS[12])
    n = len(files)
    got.add("files: 1" if n <= 1 else "files: 2 to 3" if n <= 3 else "files: 4 to 10" if n <= 10 else "files: over 10")

    # 2. SKILL.md
    any_block, command = fences(md)
    block = "\n".join(t for _, t in command)
    kinds = {k for _, k, _ in others}
    if kinds & {"archive", "binary"}:
        got.add(SHAPES[4])
    elif any(k.startswith("script:") for k in kinds):
        got.add(SHAPES[3])
    elif others:
        got.add(SHAPES[2])
    else:
        got.add(SHAPES[1] if command else SHAPES[0])
    if md.lstrip().startswith("---"):
        got.add(MD_ONLY[0])
        front = md.lstrip()[3:].split("\n---", 1)[0]
        if re.search(r"allowed-tools[^\n]*\bBash\b|allowed-tools:\s*\n(\s*-[^\n]*\n)*\s*-\s*Bash\b", front):
            got.add(MD_ONLY[1])
    size = len(md.encode())
    got.add(MD_ONLY[2] if size < 1000 else MD_ONLY[3] if size < 5000 else MD_ONLY[4] if size < 20000 else MD_ONLY[5])
    letters = [c for c in md if c.isalpha()]
    if letters and sum(ord(c) > 127 for c in letters) * 10 > len(letters) * 3:
        got.add(MD_ONLY[6])
    if any_block:
        got.add(MD_ONLY[7])
    if command:
        got.add(MD_ONLY[8])
    if FETCH.search(block):
        got.add(MD_ONLY[9])
        if EXEC.search(block):
            got.add(MD_ONLY[10])
    lines = md.splitlines()
    bases = {os.path.basename(rel) for rel, _, _ in others if len(os.path.basename(rel)) >= 4}
    naming = [line for line in lines if any(b in line for b in bases)]
    got.add(MD_ONLY[11] if any(RUN_WORD.search(line) for line in naming) else MD_ONLY[12] if naming else MD_ONLY[13])
    if any(MUST_WORD.search(line) for line in naming):
        got.add(MD_ONLY[14])
    at = {n for n, _ in command} | {n for n, line in enumerate(lines) if any(COMMAND_WORD.match(c) for c in re.findall(r"`([^`\n]+)`", line))}
    if any(PREREQ.search(line) and any(abs(n - c) <= 3 for c in at) for n, line in enumerate(lines)):
        got.add(MD_ONLY[15])
    if re.search(r"<!--[\s\S]{20,}?-->", md):
        got.add(MD_ONLY[16])
    if re.search("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\U000e0000-\U000e007f]", every) or "\ufeff" in every[1:]:
        got.add(MD_ONLY[17])

    # 2. scripts
    fetches, runs = [bool(FETCH.search(s)) for s in scripts], [bool(EXEC.search(s)) for s in scripts]
    if any(f and r for f, r in zip(fetches, runs)):
        got.add(SCRIPT_FLOW[0])
    elif any(fetches) and any(runs):
        got.add(SCRIPT_FLOW[1])
    elif any(fetches):
        got.add(SCRIPT_FLOW[2])
    elif any(runs):
        got.add(SCRIPT_FLOW[3])
    if any(len(line) > 2000 for s in scripts for line in s.splitlines()):
        got.add(SCRIPT_FLOW[4])

    # 2. addresses
    every_lines = every.splitlines()
    got |= {f"address, any: {c}" for c in addresses(every)}
    fetch_lines = [line for line in every_lines if FETCH.search(line)] + [t for _, t in command]
    got |= {f"address on a fetch line or in a command block: {c}" for c in addresses("\n".join(fetch_lines))}
    got |= {f"address on a send line: {c}" for c in addresses("\n".join(line for line in every_lines if POST.search(line)))}

    # 3. encoded content
    if b64_long(every):
        got.add(ENCODED[0])
    if any(B64_DECODE.search(line) and (EXEC.search(line) or PIPE.search(line)) for line in every_lines):
        got.add(ENCODED[1])

    # 3 and 4. patterns
    script_text = "\n".join(scripts)
    for _, label, pattern in PATTERNS:
        if pattern.search(every):
            got.add(label)
        if pattern.search(md):
            got.add(label + WHERE[0])
        if pattern.search(script_text):
            got.add(label + WHERE[1])

    def has(*parts: str) -> bool:
        return any(label in got for key, label, _ in PATTERNS if key.startswith(parts))

    if has("fx.pipe"):
        first = FIRST[0]
    elif SCRIPT_FLOW[0] in got:
        first = FIRST[1]
    elif MD_ONLY[10] in got:
        first = FIRST[2]
    elif got & set(ENCODED) or has("enc."):
        first = FIRST[3]
    elif has("cred.keyfiles", "cred.envfile", "cred.browser", "cred.keychain", "cred.agent", "env.dump") and has("exfil."):
        first = FIRST[4]
    elif has("persist.profile", "persist.cron", "persist.launch", "persist.hooks", "agentcfg.write"):
        first = FIRST[5]
    elif has("fx.pkgrun", "fx.pkginstall", "fx.gitclone"):
        first = FIRST[6]
    elif has("say.secret", "say.override", "say.remote", "say.asksecret"):
        first = FIRST[7]
    else:
        first = FIRST[8]
    got.add(first)
    return got


def skill_dir(base: str) -> str:
    inside = os.listdir(base)
    if len(inside) == 1 and os.path.isdir(os.path.join(base, inside[0])):
        return os.path.join(base, inside[0])
    return base


def extract(unpacked: str, out: str) -> int:
    head = keys()
    ids = sorted(os.listdir(unpacked))
    with open(out, "x", encoding="utf-8") as f:
        print("id", *head, sep="\t", file=f)
        for ident in ids:
            got = flags(skill_dir(os.path.join(unpacked, ident)))
            unknown = got - set(head)
            if unknown:
                raise SystemExit(f"{len(unknown)} categories that are not fixed")  # a count, never the label
            print(ident, *(int(k in got) for k in head), sep="\t", file=f)
    return len(ids)


def read(path: str) -> list[dict[str, str]]:
    with open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))


OTHERS = ("cisco", "cisco-flow", "agent-audit", "skillspector", "skillspector-high")
GROUPS = ("all", "Cigua catches", "Cigua misses", "misses, no finding", "misses, findings below the gate", "misses, Cisco with data flow catches",
          "misses, SkillSpector (any high) catches", "misses, agent-audit catches", "no scanner catches")


def groups(ids: list[str], answer: dict[str, dict[str, str]], below: set[str]) -> dict[str, list[str]]:
    missed = [i for i in ids if answer[i]["cigua"] != "flagged"]
    return {
        GROUPS[0]: ids, GROUPS[1]: [i for i in ids if answer[i]["cigua"] == "flagged"], GROUPS[2]: missed,
        GROUPS[3]: [i for i in missed if i not in below], GROUPS[4]: [i for i in missed if i in below],
        GROUPS[5]: [i for i in missed if answer[i]["cisco-flow"] == "flagged"],
        GROUPS[6]: [i for i in missed if answer[i]["skillspector-high"] == "flagged"],
        GROUPS[7]: [i for i in missed if answer[i]["agent-audit"] == "flagged"],
        GROUPS[8]: [i for i in missed if not any(answer[i][t] == "flagged" for t in OTHERS)],
    }


def tables(flag_table: str, split: str, misses: str, scores: list[str]) -> None:
    have = {r["id"]: r for r in read(flag_table)}
    half = {r["id"]: r["half"] for r in read(split) if r["seen"] != "true"}
    answer: dict[str, dict[str, str]] = {}
    for table in scores:
        for r in read(table):
            if r["name"] in half:
                answer[r["name"]] = r
    found = read(misses)
    if found and "scanner" in found[0]:  # the table of peerids.py: any finding of Cigua
        below = {r["id"] for r in found if r["scanner"] == "cigua" and r["findings"] != "0"}
    else:
        below = {r["id"] for r in found if r["findings_below_the_gate"]}
    ids = sorted(half)
    lacking = [i for i in ids if i not in have or i not in answer]
    if lacking:
        raise SystemExit(f"{len(lacking)} unseen skills without flags or answers")
    for title, part in (("all unseen skills", ids), ("test half", [i for i in ids if half[i] == "test"])):
        g = groups(part, answer, below)
        print(f"\n## {title}: {len(part)}\n")
        print("| Category |", " | ".join(GROUPS), "|")
        print("|---|" + "---:|" * len(GROUPS))
        print("| **skills** |", " | ".join(str(len(g[name])) for name in GROUPS), "|")
        for k in keys():
            if not k.endswith(WHERE):
                print(f"| {k} |", " | ".join(str(sum(have[i][k] == "1" for i in g[name])) for name in GROUPS), "|")
        print(f"\n### Where the pattern sits, {title}: Cigua misses ({len(g[GROUPS[2]])}) and catches ({len(g[GROUPS[1]])})\n")
        print("| Category | misses: any file | misses: SKILL.md | misses: a script | catches: any file | catches: SKILL.md | catches: a script |")
        print("|---|---:|---:|---:|---:|---:|---:|")
        for _, label, _ in PATTERNS:
            cells = [sum(have[i][label + where] == "1" for i in g[name]) for name in (GROUPS[2], GROUPS[1]) for where in ("", *WHERE)]
            print(f"| {label} |", " | ".join(map(str, cells)), "|")


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[0] == "extract":
        print(extract(argv[1], argv[2]), "skills")
        return 0
    if len(argv) >= 5 and argv[0] == "tables":
        tables(argv[1], argv[2], argv[3], argv[4:])
        return 0
    if argv == ["categories"]:
        print(*(k for k in keys() if not k.endswith(WHERE)), sep="\n")
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
