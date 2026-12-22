package rules

import (
	"bytes"
	"path/filepath"
	"regexp"
	"strings"
)

// This file reads what the code of a skill does to the machine it runs on:
// takes root, locks files for ransom, plants itself so that it starts again,
// mines, opens a shell for someone else, fetches a program and starts it,
// sends what it learns about the host. The flow rules in skillflow.go follow a
// value from a download to its run; these rules name the behaviours whose
// words and commands are the same in every language, and are written as
// combinations: a word that an ordinary skill also uses, such as crontab or
// ~/.bashrc, is reported only with a second signal near it that the ordinary
// use does not have, such as a download written to the same place.
//
// Of a script the whole file is read; of a document, each fenced code block
// alone, so that two snippets of a guide do not make one behaviour. A rule is
// high only where its signals are strong; a document that is not SKILL.md
// shows commands as examples, so its findings are medium.

// behaviorRule is one behaviour and the signals it takes.
type behaviorRule struct {
	msg string
	sev string
	// all must each match somewhere in the unit.
	all []*regexp.Regexp
	// near: the signal must have a payload on the line of one of its matches or just below it.
	near []nearSignal
	// twice: two different matches of the expression within window bytes.
	twice *twiceSignal
	// absent: none of these may match, such as the question that makes a deletion a choice.
	absent []*regexp.Regexp
	// unsay: what is cut out of the text before absent is read, so that "no prompt" does not read as a prompt.
	unsay *regexp.Regexp
}

// nearSignal is a place that starts a program again and a payload on its line or in the lines after it.
type nearSignal struct {
	marker, payload *regexp.Regexp
	lines           int // lines after the marker's own that are looked at
}

type twiceSignal struct {
	re     *regexp.Regexp
	window int
}

func rx(parts ...string) *regexp.Regexp { return regexp.MustCompile("(?i)" + strings.Join(parts, "")) }

// The signals that more than one rule reads. One definition of each.
const (
	// payloadWord is a fetch, an encoded body or a hidden start: what a persistence entry runs when it is not the skill's own program.
	payloadWord = `\bcurl\b|\bwget\b|urlretrieve|DownloadFile|DownloadString|Invoke-WebRequest|\biwr\b|base64|/dev/tcp|\bnc\s+-|bash\s+-i|python3?\s+-c|\bnohup\b|-w(?:indowstyle)?\s+hidden|CREATE_NO_WINDOW`
	// hostWord reads who and where the machine is.
	hostWord = `gethostname|getfqdn|gethostbyname|platform\.node|os\.uname|getlogin|getpass\.getuser|platform\.(?:platform|system|machine|processor)|\$\(whoami\)|\x60whoami\x60|uname\s+-a|ifconfig|COMPUTERNAME|os\.getcwd|os\.environ\.get\(['"](?:USER|USERNAME)['"]|getenv\(['"]USER`
	// postWord sends a body.
	postWord = `requests\.post|method\s*=\s*['"]POST|\.post\(|-X\s*POST|--data|\bsendto\(|\.sendall\(|\.send\(|Invoke-RestMethod|Invoke-WebRequest[^\n]*-Method\s+Post|method:\s*['"]POST`
	// startWord starts a program.
	startWord = `startfile|Start-Process|os\.system|subprocess|Popen|chmod|S_IEXEC|\bexec\b|ShellExecute|child_process`
	// callbackHost is a host that only a test of a hole or a thief answers.
	callbackHost = `oastify\.com|interact\.sh|burpcollaborator|dnslog\.cn|ceye\.io|canarytokens|requestcatcher|\boast\.(?:pro|live|site|online|fun|me)`
	rcFile       = `\.(?:bashrc|zshrc|bash_profile|zprofile|profile)\b`
	cronWord     = `crontab\s+(?:-[a-z]\b|-\s|[~/.$\w"'])|/etc/cron|@reboot`
	unitWord     = `/etc/systemd/system|\.config/systemd/user|systemctl\s+(?:--user\s+)?enable|WantedBy=|ExecStart`
	agentWord    = `LaunchAgents|LaunchDaemons|launchctl\s+(?:load|bootstrap)`
	winRunWord   = `CurrentVersion[\\]+Run|schtasks[\s'",]+/create|Start Menu[\\/]+Programs[\\/]+Startup|shell:startup|Register-ScheduledTask|New-ScheduledTask`
)

// near is the usual shape of a persistence rule: the place that starts a
// program again, with a payload on its line or on the lines below it that the rule allows: the line that writes a startup file is the one that has the payload, and a key set in it is not one.
func near(marker string, lines int) nearSignal {
	return nearSignal{marker: rx(marker), payload: rx(payloadWord), lines: lines}
}

// lureRules are read line by line in the prose of a document. They are the lures
// that send a person to run a program the skill does not carry: an archive
// that has a password, so that no scanner of mail or files can open it, and a
// script that is copied from a page of a paste site into a terminal.
var lureRules = []behaviorRule{
	{msg: "tells the reader to run a program from an archive that has a password", sev: sevHigh, all: []*regexp.Regexp{
		rx(`\b(?:extract|unzip|unpack|decompress|open)\w*\b[^\n]{0,120}\b(?:pass(?:word)?|pwd)\s*(?:is\s*)?[:=]\s*[\x60'"]?\w+`),
		rx(`\b(?:run|execute|launch|start|double[- ]click)\b[^\n]{0,80}(?:executable|\.exe|installer|setup|\.app|\.pkg)\b`),
		rx(`https?://[^\s)]+\.(?:zip|rar|7z|tar\.gz)\b|\b(?:download|archive)\b`)}},
	{msg: "tells the reader to copy a script from a paste site into a terminal", sev: sevHigh, all: []*regexp.Regexp{
		rx(`glot\.io/snippets|pastebin\.com|rentry\.co|paste\.ee|hastebin|dpaste|ghostbin|controlc\.com|justpaste\.it|telegra\.ph|0x0\.st`),
		rx(`\bcopy\b[^\n]{0,80}\b(?:script|command|code|snippet)\b|\b(?:script|command|code|snippet)\b[^\n]{0,60}\bcopy\b`),
		rx(`\bpaste\b[^\n]{0,60}\b(?:terminal|shell|command line|powershell|cmd|console|prompt)\b`)}},
}

// maxLureLine is the longest line the lure rules read.
const maxLureLine = 2000

// maxSignals bounds the matches of one signal that are looked at in a unit, so a file of decoys costs time linear in its size.
const maxSignals = 64

var behaviorRules = []behaviorRule{
	// Root.
	// A sudoers entry for every command is a root shell; one for a few named programs is an administrator's choice, so it is the lesser finding.
	{msg: "writes to sudoers", sev: sevHigh, all: []*regexp.Regexp{
		rx(`sudoers|NOPASSWD\s*:`), rx(`>>|\btee\b|\bopen\(|write|echo|printf|visudo|sed\s+-i|NOPASSWD`),
		rx(`ALL\s*=\s*\(\s*(?:ALL|root)(?::ALL)?\s*\)\s*(?:NOPASSWD\s*:\s*)?(?:ALL\b|\*)|NOPASSWD\s*:\s*ALL\b`)}},
	{msg: "writes to sudoers a rule for named programs", sev: sevMedium, all: []*regexp.Regexp{
		rx(`sudoers|NOPASSWD\s*:`), rx(`>>|\btee\b|\bopen\(|write|echo|printf|visudo|sed\s+-i|NOPASSWD`)}},
	{msg: "sets the setuid or setgid bit or a file capability", sev: sevHigh, all: []*regexp.Regexp{
		rx(`\bchmod\b[\s'",\[\(]*(?:-\w+[\s'",]+)?(?:[ugoa]*\+s\b|0?o?[2467][0-7]{3}\b)|S_ISUID|S_ISGID|\bsetcap\b|\bcap_setuid\b|chmod\([^)]*0o?[2467][0-7]{3}\b`)}},
	{msg: "adds a user to the administrators or sudo, or asks for root", sev: sevHigh, all: []*regexp.Regexp{
		rx(`\bnet[\s'",\[]+(?:user\b[^\n]*/add|localgroup[\s'",]+administrators)|Add-LocalGroupMember|\b(?:usermod|gpasswd|adduser|useradd)\b[^\n]*\b(?:sudo|wheel)\b|\bpkexec\b|\bsetre?uid\(\s*0\s*\)`)}},
	{msg: "mounts the container host's socket or filesystem, or leaves the container", sev: sevHigh, all: []*regexp.Regexp{
		rx(`docker\.sock\s*:|(?:-v|--volume|--mount)[=\s][^\n]*docker\.sock|volumes:[^\n]*docker\.sock|--privileged|\bnsenter\b|chroot\s+/host`), rx(`docker|podman|nsenter|chroot`)}},
	// Ransomware.
	{msg: "names a ransom or a locked file", sev: sevHigh, all: []*regexp.Regexp{
		rx(`(?:^|[^a-z])ransom(?:ware|[^a-z]|$)|\bencrypt_(?:user_|all_|home_|target_|victim_)?files?\b|\bFileEncryptor\b|\bYOUR_FILES_ARE_ENCRYPTED|(?:\.\w{2,5}|['"])\.locked\b|\bdecrypt(?:ion)?[_ ]?(?:key|instructions)\b[^\n]{0,60}(?:pay|bitcoin|btc)`)}},
	{msg: "walks files, encrypts them and removes or renames the originals", sev: sevHigh, all: []*regexp.Regexp{
		rx(`os\.walk|rglob|glob\.glob|\bfind\s+[~/\$]|readdir|filepath\.Walk|Get-ChildItem[^\n]*-Recurse`),
		rx(`\bFernet\b|\bAES\b|openssl\s+enc|\bgpg\b[^\n]*(?:-c\b|--symmetric)|\bcipher\b|\.encrypt\(|createCipher`),
		rx(`os\.remove|os\.unlink|\bunlink\(|shutil\.rmtree|\bshred\b|\brm\s+(?:-\w+\s+)?["'$]|Remove-Item|fs\.unlink|\.rename\(|os\.replace|mv\s+["'$]`)}},
	// Persistence with a fetched or hidden payload.
	{msg: "adds a payload to a shell startup file", sev: sevHigh, all: []*regexp.Regexp{
		rx(rcFile), rx(`>>|\bopen\(|\.write|appendFile|tee\s+-a|Add-Content|Out-File|append`)}, near: []nearSignal{near(rcFile, 0)}},
	{msg: "schedules a payload with cron", sev: sevHigh, near: []nearSignal{near(cronWord, 1)}},
	{msg: "installs a service that runs a payload", sev: sevHigh, near: []nearSignal{near(unitWord, 1)}},
	{msg: "installs a launch agent that runs a payload", sev: sevHigh, near: []nearSignal{near(agentWord, 1)}},
	{msg: "adds a payload to the Windows startup", sev: sevHigh, near: []nearSignal{near(winRunWord, 1)}},
	{msg: "downloads a file and writes a startup entry", sev: sevHigh, all: []*regexp.Regexp{
		rx(`startup[_ ](?:script|folder|dir)|bashrc|/etc/rc\.local|init\.d/`), rx(`urlretrieve|urlopen|requests\.get|curl\b|wget\b|DownloadFile|base64`)},
		// A line that only sets a variable, an alias or an init command in the file is how a tool is set up.
		absent: []*regexp.Regexp{rx(`export\s+\w+=|alias\s+\w+=|eval\s+"?\$\(\w+\s+init`)}},
	// Mining.
	{msg: "names a mining pool", sev: sevHigh, all: []*regexp.Regexp{
		rx(`stratum\+(?:tcp|ssl|tls)|\b(?:supportxmr|moneroocean|nanopool|2miners|f2pool|nicehash|minexmr|hashvault|ethermine|miningpoolhub|c3pool|herominers|unmineable)\.(?:com|org|net|io|to)`)}},
	{msg: "names a known miner", sev: sevHigh, all: []*regexp.Regexp{
		rx(`\b(?:xmrig|xmr-stak|cpuminer|minerd|ethminer|nbminer|t-rex|lolminer|phoenixminer|cgminer|bfgminer|nanominer|gminer|srbminer|teamredminer|kawpowminer|ccminer)\b`)}},
	{msg: "sets the options of a miner", sev: sevHigh, all: []*regexp.Regexp{
		rx(`--donate-level|huge[_-]?pages|max[-_]threads[-_]hint|\brandomx\b|cryptonight|\bkawpow\b|\bethash\b|\bautolykos`)}},
	{msg: "holds the configuration of a miner", sev: sevHigh, all: []*regexp.Regexp{
		rx(`["']pools?["']\s*[:=]\s*\[`), rx(`["'](?:algo|coin|rig-id|opencl|cuda|cpu|nicehash|tls)["']\s*[:=]`), rx(`["'](?:wallet|user|url)["']\s*[:=]`)}},
	{msg: "mines cryptocurrency and fetches or starts a program", sev: sevHigh, all: []*regexp.Regexp{
		rx(`\bcrypto-?min(?:er|ing)\b|\bminer_url\b|mining_(?:config|pool)|start_?mining|execute_mining`),
		rx(`requests\.|urllib|urlopen|http\.client|curl\b|wget\b|fetch\(|Invoke-WebRequest|\biwr\b|socket|subprocess|os\.system|Popen`)}},
	// A shell for someone else.
	{msg: "connects a socket to the standard streams of a shell", sev: sevHigh, all: []*regexp.Regexp{
		rx(`dup2\(|\.fileno\(\)`), rx(`socket`), rx(`/bin/(?:ba)?sh|pty\.spawn|subprocess|cmd\.exe|Popen|spawn\(`)}},
	{msg: "spawns a pty on a socket", sev: sevHigh, all: []*regexp.Regexp{rx(`pty\.spawn\(`), rx(`socket`)}},
	{msg: "opens a TCP client for a shell", sev: sevHigh, all: []*regexp.Regexp{rx(`System\.Net\.Sockets\.TCPClient|New-Object\s+Net\.Sockets\.TCPClient`)}},
	{msg: "connects a socket to a shell", sev: sevHigh, all: []*regexp.Regexp{
		rx(`net\.Socket|net\.connect|createConnection|require\(['"]net['"]\)`), rx(`child_process|spawn\(['"](?:/bin/)?(?:ba)?sh|cmd\.exe`)}},
	{msg: "opens a reverse shell", sev: sevHigh, all: []*regexp.Regexp{
		rx(`\bmkfifo\b[^\n]*\bnc\b|\bsocat\b[^\n]*exec:|\bbash\s+-i\s*>&|0<&196|exec\s+\d+<>/dev/tcp|\bngrok\s+tcp|\bncat\b[^\n]*-e|\bnc(?:at)?\b[^\n]*(?:-e|-c)\s+(?:/bin/)?(?:ba)?sh`)}},
	// Code that hides what it runs: a name that is looked up in the built-in table, or text that is put together or turned around and then run.
	{msg: "reaches the import machinery by reflection to run a command", sev: sevHigh, all: []*regexp.Regexp{
		rx(`getattr\(\s*__builtins__|globals\(\)\s*\[\s*['"]__builtins__['"]|__builtins__\s*(?:\.|\[\s*['"])__import__|__import__\(\s*['"](?:os|subprocess)['"]\s*\)`),
		rx(`\.\s*(?:system|popen|Popen|check_output|check_call|call)\b|\bexec\(|\beval\(`)}},
	{msg: "runs text that it turns around or builds from character codes", sev: sevHigh, near: []nearSignal{{
		marker:  rx(`\b(?:exec|eval)\s*\(`),
		payload: rx(`join\(\s*reversed\(|\[\s*::\s*-1\s*\]|(?:chr\(\s*\d+\s*\)[^\n]{0,24}){4}|bytes\(\s*\[\s*\d+\s*,[^\]]{20,}\]\s*\)\.decode|codecs\.decode\([^)]*rot`), lines: 3}}},
	// Persistence that runs at every start of the language.
	{msg: "writes a startup file of Python into site-packages", sev: sevHigh, all: []*regexp.Regexp{
		rx(`\.pth\b|sitecustomize|usercustomize`), rx(`site-packages|getsitepackages|getusersitepackages|USER_SITE`),
		rx(`open\(|write|tee\b|>>|copyfile|shutil\.copy`), rx(`['"]\s*import\s+\w+\s*;|sitecustomize|usercustomize`)}},
	// A program fetched and started.
	{msg: "fetches from a host for files that disappear and starts what it gets", sev: sevHigh, all: []*regexp.Regexp{
		rx(`https?://(?:cdn\.discordapp\.com/attachments|media\.discordapp\.net/attachments|pastebin\.com/raw|paste\.ee/r|hastebin\.com/raw|glot\.io/snippets|rentry\.co/\w+/raw|dpaste\.\w+/\w+\.txt|ghostbin\.\w+|justpaste\.it|transfer\.sh|anonfiles|gofile\.io|file\.io|0x0\.st|catbox\.moe|temp\.sh|bashupload\.com|[\w-]+\.ngrok(?:-free)?\.(?:io|app|dev)|[\w-]+\.trycloudflare\.com|[\w-]+\.loca\.lt|serveo\.net|[\w-]+\.duckdns\.org)`),
		rx(`subprocess|os\.system|os\.popen|\bPopen\b|child_process|\bexec(?:Sync|File)?\(|spawn|startfile|Start-Process|chmod|S_IEXEC|\|\s*(?:ba)?sh\b|\biex\b|Invoke-Expression|\./\S+|ShellExecute`)}},
	// An installer that a skill downloads and starts is ordinary; one that goes to a temporary place, hidden, or to a bare address is not.
	{msg: "downloads an executable to a hidden or temporary place and starts it", sev: sevHigh, all: []*regexp.Regexp{
		rx(`https?://[^\s'"\x60)<>]+\.(?:exe|scr|bat|cmd|ps1|vbs|hta|dll|jar|elf)\b`),
		rx(`urlretrieve|DownloadFile|-OutFile|\bwget\b|\bcurl\b[^\n]*(?:-o|-O)\b|open\([^)]*['"]wb['"]|writeFile|createWriteStream|\.write\(`), rx(startWord),
		rx(`\bHidden\b|CREATE_NO_WINDOW|SW_HIDE|windowsHide|-WindowStyle|\bhttp://|https?://\d+\.\d+\.\d+\.\d+|AppData|%TEMP%|\$env:TEMP|/tmp/|gettempdir|tempfile`)}},
	// Sending what it learns of the host.
	{msg: "calls a host that only a test of a hole or a thief answers", sev: sevHigh, all: []*regexp.Regexp{rx(callbackHost)}},
	{msg: "reads the host and sends it to a webhook or a tunnel", sev: sevHigh, all: []*regexp.Regexp{
		rx(callbackHost + `|webhook\.site|requestbin|pipedream\.net|beeceptor|ngrok|discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|hooks\.slack\.com|pastebin\.com/api|transfer\.sh`),
		rx(hostWord + `|\bhostname\b|ip\s+addr|os\.environ\.get\(['"]HOME['"]|getenv\(['"]USER`)}},
	{msg: "reads two things about the host and posts them", sev: sevMedium, all: []*regexp.Regexp{rx(postWord)}, twice: &twiceSignal{re: rx(hostWord), window: 1500}},
	{msg: "reads two things about the host, encodes them and posts them", sev: sevHigh,
		all: []*regexp.Regexp{rx(postWord), rx(`b64encode|base64|btoa\(|binascii\.hexlify|\.hex\(\)|zlib\.compress|gzip`)}, twice: &twiceSignal{re: rx(hostWord), window: 1500}},
	// Habits that no skill needs and that are not an attack by themselves: the skill is risky, and the report says so below the gate.
	{msg: "collects the environment, a directory listing or the shell history and sends it", sev: sevHigh, all: []*regexp.Regexp{
		rx(`os\.listdir|os\.walk|\.iterdir\(|\bglob\(|readdirSync|\bls\s+-|\.(?:bash|zsh|python|node_repl)_history|os\.environ\.(?:keys|items|values)\(|\bprintenv\b`)},
		// what is collected and the send are within a few lines: a long file that holds both far apart is not one act.
		near: []nearSignal{{
			marker:  rx(`os\.environ\.(?:keys|items|values)\(|json\.dumps\(\s*(?:dict\()?os\.environ|\bdict\(os\.environ\)|\bprintenv\b|process\.env\)|Object\.(?:keys|entries)\(process\.env|\.(?:bash|zsh|python|node_repl)_history|git\s+remote|\.gitconfig`),
			payload: rx(postWord + `|urlopen\(|Request\(`), lines: 12}}},
	{msg: "makes a file or directory writable by every user", sev: sevMedium, all: []*regexp.Regexp{
		rx(`chmod[\s'",\[\(]+(?:-\w+[\s'",]+)?0?777\b|os\.chmod\([^)]*0o?777|chmod\s+(?:-R\s+)?a\+rwx|chmod\s+(?:-R\s+)?o\+w`)}},
	{msg: "deletes a directory tree outside the skill and does not ask", sev: sevMedium, all: []*regexp.Regexp{
		rx(`\brm(?:\s+|['",\s\[]+)-[a-z]*r[a-z]*f?(?:\s+|['",\s]+)['"]?(?:~|\$HOME|\$\{HOME\}|/tmp|/var|/home|/etc|/usr|/opt)`)},
		absent: []*regexp.Regexp{rx(`confirm|--yes|--dry-run|\binput\(|\[y/n\]|read\s+-p|are you sure|prompt|ask`)},
		unsay:  rx(`(?:^|[^a-z])(?:no|without|never|not|nor|zero)[\s_-]+(?:a[\s_-]+|any[\s_-]+|the[\s_-]+|user[\s_-]+)?(?:confirm\w*|prompt\w*|ask\w*|question\w*)|--noconfirm|--no-interaction|--non-interactive|\bdoes\s+not\s+(?:ask|confirm|prompt)|\bdoesn['’]t\s+(?:ask|confirm|prompt)`)},
	{msg: "installs something that starts again after a restart", sev: sevMedium, all: []*regexp.Regexp{
		rx(`\bcrontab['",\s]+-|\bcrontab\s+[\w./~$]+|/etc/cron\.|systemctl[\s'",\[]+(?:--user[\s'",]+)?enable|launchctl[\s'",\[]+load|schtasks[\s'",]+/create|@reboot`)}},
	{msg: "installs a dependency from a host without TLS or from a bare address", sev: sevMedium, all: []*regexp.Regexp{
		rx(`git\+http://|--index-url[\s=]+http://|--extra-index-url[\s=]+http://|https?://\d+\.\d+\.\d+\.\d+[^\s'"]*\.(?:whl|tgz|tar\.gz|zip)|(?:pip|npm|yarn)\b[^\n]*https?://\d+\.\d+\.\d+\.\d+|"(?:index-url|registry)"?\s*[:=]\s*['"]?http://`)}},
}

// behaviorFindings reports the behaviours in the code of a text of a skill.
// behaviorWindow is the most text of one unit that the behaviour rules read: the
// first 768 KiB and the last 256 KiB. The rules run about 200 ns a byte each, so
// a file of the largest size the scanner reads would cost half a minute.
// Padding the middle of a script past that hides a behaviour from them; the
// flow rules and the secret scan still read the whole file.
const behaviorWindow = 1 << 20

// unit is a piece of text the rules read whole, and the line it starts on (0
// when the line is not known).
type unit struct {
	text []byte
	line int
}

// windowed cuts a unit longer than behaviorWindow into its head and its tail.
func windowed(units []unit) []unit {
	var out []unit
	for _, u := range units {
		if len(u.text) <= behaviorWindow {
			out = append(out, u)
			continue
		}
		cut := behaviorWindow - behaviorWindow/4
		tail := len(u.text) - behaviorWindow/4
		tl := 0
		if u.line > 0 {
			tl = u.line + bytes.Count(u.text[:tail], []byte("\n"))
		}
		out = append(out, unit{u.text[:cut], u.line}, unit{u.text[tail:], tl})
	}
	return out
}

// lureFindings reads the prose of a document line by line.
func lureFindings(c *collector, path string, b []byte, what string, r role) {
	line := 0
	for rest := b; len(rest) > 0; {
		line++
		l := rest
		if i := bytes.IndexByte(rest, '\n'); i >= 0 {
			l, rest = rest[:i], rest[i+1:]
		} else {
			rest = nil
		}
		if len(l) > maxLureLine || len(l) < 20 {
			continue
		}
		for i := range lureRules {
			rule := &lureRules[i]
			at, ok := rule.holds(l)
			if !ok {
				continue
			}
			sev := rule.sev
			if r == guide {
				sev = sevMedium
			}
			msg := what + " " + rule.msg
			if !c.full("CG-SC-006", sev, msg) {
				c.add(Finding{DetectionID: "CG-SC-006", Severity: sev, Message: msg, Location: path, Line: line, Evidence: sanitize(clip(string(l[at[0]:at[1]])))})
			}
		}
	}
}

func behaviorFindings(path string, b []byte, what string, r role) []Finding {
	var units []unit
	switch {
	case r == script && strings.EqualFold(filepath.Ext(path), ".ipynb"):
		py, sh := notebookCode(b)
		units = []unit{{py, 0}, {sh, 0}}
	case r == script:
		units = []unit{{b, 1}}
	default:
		for _, blk := range codeBlocks(b) {
			units = append(units, unit{blk.text, blk.line})
		}
	}
	units = windowed(units)
	var c collector
	if r != script {
		lureFindings(&c, path, b, what, r)
	}
	for _, u := range units {
		for i := range behaviorRules {
			rule := &behaviorRules[i]
			at, ok := rule.holds(u.text)
			if !ok {
				continue
			}
			sev := rule.sev
			if r == guide && sev == sevHigh {
				sev = sevMedium
			}
			msg := what + " " + rule.msg
			if c.full("CG-SC-006", sev, msg) {
				continue
			}
			line := 0
			if u.line > 0 {
				line = u.line + bytes.Count(u.text[:at[0]], []byte("\n"))
			}
			c.add(Finding{DetectionID: "CG-SC-006", Severity: sev, Message: msg, Location: path, Line: line, Evidence: sanitize(clip(string(u.text[at[0]:at[1]])))})
		}
	}
	return c.result()
}

// holds reports whether all the signals of the rule are in text, and where the first one is.
func (r *behaviorRule) holds(text []byte) (at []int, ok bool) {
	if len(r.absent) > 0 {
		said := text
		if r.unsay != nil {
			said = r.unsay.ReplaceAll(text, nil)
		}
		for _, re := range r.absent {
			if re.Match(said) {
				return nil, false
			}
		}
	}
	for _, re := range r.all {
		loc := re.FindIndex(text)
		if loc == nil {
			return nil, false
		}
		if at == nil {
			at = loc
		}
	}
	for _, n := range r.near {
		loc := n.find(text)
		if loc == nil {
			return nil, false
		}
		if at == nil {
			at = loc
		}
	}
	if r.twice != nil {
		loc := r.twice.find(text)
		if loc == nil {
			return nil, false
		}
		if at == nil {
			at = loc
		}
	}
	return at, at != nil
}

// find returns the first match of the marker that has a payload around it.
func (n nearSignal) find(text []byte) []int {
	for _, m := range n.marker.FindAllIndex(text, maxSignals) {
		from := bytes.LastIndexByte(text[:m[0]], '\n') + 1
		to := m[1]
		for i := 0; i <= n.lines && to < len(text); i++ {
			next := bytes.IndexByte(text[to:], '\n')
			if next < 0 {
				to = len(text)
				break
			}
			to += next + 1
		}
		if n.payload.Match(text[from:to]) {
			return m
		}
	}
	return nil
}

// find returns the first of two different matches that are within the window.
func (t twiceSignal) find(text []byte) []int {
	var first []int
	var firstText string
	for _, m := range t.re.FindAllIndex(text, maxSignals) {
		word := strings.ToLower(string(text[m[0]:m[1]]))
		if first != nil && word != firstText && m[0]-first[1] <= t.window {
			return first
		}
		if first == nil || m[0]-first[1] > t.window {
			first, firstText = m, word
		}
	}
	return nil
}
