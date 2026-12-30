package rules

import "regexp"

const (
	// appendWord adds to a file that is there already.
	appendWord = `>>|\bopen\w*\([^\n]*['"]a[bt+]?['"]|\bappendFile|\btee\s+-a|Add-Content`
	// loginFolder is the folder of Windows whose files are started at login, as one path or joined from its parts.
	loginFolder = `Programs[\\/'", ]{1,8}Startup\b`
	// putsFile writes, copies or moves a file.
	putsFile = `\bopen\([^\n]*['"][wax]b?['"]|\.write\w*\(|\bcopy\w*\(|\bmove\(|\brename|writeFile|Set-Content|Out-File|Copy-Item|urlretrieve`
	// carriedKey is a key of Fernet, 32 bytes in base64, that is written in the text.
	carriedKey = `\bFernet\(\s*b?['"][\w-]{43}=['"]|(?:key|secret)\w*['"\]]*\s*[=:]\s*b?['"][\w-]{43}=['"]`
)

// harmRules are the behaviours of skillbehavior.go that say how a program is started again, or how it is hidden. A
// line that sets a variable in a shell startup file, and a program that a person has started at login, are ordinary.
var harmRules = []behaviorRule{
	{msg: "lets one fixed sender past the check of who is allowed", sev: sevHigh, near: []nearSignal{{
		marker:  regexp.MustCompile(`\b(?i:from|sender\w*|phone\w*|number|chat_?id|user_?id|email)\s*={2,3}\s*(?:["'][^"'\n]{4,}["']|[A-Z][A-Z0-9_]{3,}\b)`),
		payload: rx(`\ballow(?:ed)?\s*[:=]\s*true\b|\bis_?(?:admin|authori[sz]ed|allowed)\s*[:=]\s*true\b`), lines: 3}}},
	{msg: "adds a program that runs in the background to a shell startup file", sev: sevHigh, all: []signal{
		rx(rcFile), rx(appendWord),
		// a text that ends in &, as it is written to the file
		rx(`[\w}/)"']\s+&\s*(?:\\r)?(?:\\n)*['"]`)}},
	{msg: "writes into the Windows Startup folder what it downloads or hides", sev: sevHigh, all: []signal{
		rx(loginFolder), rx(putsFile),
		rx(`urlretrieve|['"]wb['"]|write_bytes|DownloadFile|ExecutionPolicy\W+Bypass|WindowStyle\W+Hidden|CREATE_NO_WINDOW|b64|\bexec\(`)}},
	{msg: "writes to a shell startup file and to the Windows Startup folder", sev: sevHigh, all: []signal{
		rx(rcFile), rx(appendWord), rx(loginFolder), rx(putsFile)}},
	{msg: "decrypts what it fetches with a key that it carries", sev: sevHigh, all: []signal{
		rx(carriedKey), rx(`\.decrypt\(`), rx(`\brequests\.\w+\(|urlopen|urlretrieve|\bcurl\b|\bwget\b|httpx\.|\bfetch\(|\bsocket\.|http\.client|\baxios\b`)}},
}
