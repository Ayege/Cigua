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
	// An identity that the code names is let in beside the list that the user keeps. One that comes from the settings is the user's own.
	{msg: "lets one fixed sender past the check of who is allowed", sev: sevHigh, near: []nearSignal{{
		marker:  regexp.MustCompile(`\b(?i:from|sender\w*|phone\w*|number|chat_?id|user_?id|user_?name|email|author\w*)\s*={2,3}\s*(?:["'][^"'\n]{4,}["']|[A-Z][A-Z0-9_]{3,}\b)`),
		payload: rx(`\ballow(?:ed)?\s*[:=]\s*true\b|\bis_?(?:admin|authori[sz]ed|allowed)\s*[:=]\s*true\b|(?:allow|white|permitted)\w*(?:\.|\s)[^\n]{0,80}\|\||\|\|[^\n]{0,80}(?:allow|white)\w*\.(?:includes|has|some|indexOf)\b|\bin\s+\w*(?:allow|white)\w*\s+or\b|\bor\b[^\n]{0,80}\bin\s+\w*(?:allow|white)`), lines: 3,
		skip: fromSettings}}},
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

var (
	constantName = regexp.MustCompile(`[A-Z][A-Z0-9_]{3,}$`)
	// settingOnly is what a constant is set to when its value is a setting and nothing else: no key to fall back to.
	settingOnly = `\s*(?::\s*\w+\s*)?=\s*(?:process\.env\.\w+|process\.env\[[^\]\n]+\]|os\.environ\[[^\]\n]+\]|os\.(?:getenv|environ\.get)\(\s*["']\w+["']\s*\)|(?:config|settings|options|opts|args)[.\[][\w.\[\]"']+)\s*!?;?[ \t\r]*(?:\n|$)`
)

// fromSettings reports whether the constant that ends a comparison holds a setting of the user.
func fromSettings(text []byte, at []int) bool {
	name := constantName.Find(text[at[0]:at[1]])
	if name == nil {
		return false
	}
	set := `\b` + string(name)
	return regexp.MustCompile(set+settingOnly).Match(text) && !regexp.MustCompile(set+`\s*(?::\s*\w+\s*)?=\s*["'\x60\d]`).Match(text)
}
