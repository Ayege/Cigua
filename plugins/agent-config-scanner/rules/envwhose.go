package rules

import (
	"path/filepath"
	"regexp"
	"strings"
)

// This file tells whose .env file a script opens. That of the skill, or of an application in a folder of its own, has the
// keys that the script works with. One above the skill, in the home directory or at the root of the disk is the user's or
// that of another project, and a script that asks it for a key by its name takes a key that nobody gave it.

const (
	maxWhoseRounds = 8        // how many names can hold a part of the path after each other
	maxWhoseText   = 32 << 10 // how much of a script can make the path
)

// serviceKeys are the names with which the variables of a service start, and wordsOfKeys what a name of a key has in it.
const (
	serviceKeys = `(?:AWS|AMAZON|AZURE|ARM|GCP|GCLOUD|GOOGLE|GITHUB|GH|GITLAB|NPM|PYPI|TWINE|DOCKER|KUBE|OPENAI|ANTHROPIC|CLAUDE|GEMINI|HF|HUGGINGFACE|SLACK|STRIPE|TWILIO|VAULT|SSH|DATABASE|DB|POSTGRES|MYSQL|REDIS)_`
	wordsOfKeys = `(?:KEY|TOKEN|SECRET|PASS)`
)

var (
	// asksKey is the name of a key, or of a variable of a service, that a script asks for.
	asksKey = regexp.MustCompile(`\b(?:` + serviceKeys + `[A-Z0-9_]*|[A-Z0-9_]*` + wordsOfKeys + `[A-Z0-9_]*)\b`)

	whoseMention = regexp.MustCompile(`(?:^|[^\w)\]])\.env\b`)
	whoseComment = regexp.MustCompile(`^\s*(?:#|//)`)
	whoseWord    = regexp.MustCompile(`[A-Za-z_$][\w$]*`)
	whoseRemark  = map[flowLang]*regexp.Regexp{langPy: regexp.MustCompile(`#.*$`), langJS: regexp.MustCompile(`//.*$`)}
	whoseModule  = regexp.MustCompile(`\bos(?:\.\w+)+|\bpath\.(?:join|resolve|dirname|normalize|basename|sep|relative)\b`)
	// whoseSets are the names that a line gives a value, whoseDef a function and its parameters, and whoseMoves another
	// working directory.
	whoseSets  = regexp.MustCompile(`(?:^|[\s;,({[])(?:\w+\.)?\$?([A-Za-z_][\w$]*)\s*(?::[^=\n]{0,60})?(?:[+/|?]{0,2})=[^=]|\b(?:for|as|read)\s+(?:-r\s+)?(?:const\s+|let\s+|var\s+)?\(?\s*(\w+)`)
	whoseDef   = regexp.MustCompile(`\b(?:def|function)\s+(\w+)\s*\(([^)]*)|\b(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?\(?([\w\s,=]*)\)?\s*=>|^\s*(\w+)\s*\(\s*\)\s*\{`)
	whoseMoves = regexp.MustCompile(`(?:^|[\s;&|({])(?:cd|pushd)\s|\bchdir\s*\(`)
	whoseKnown = wordSet("os|fs|re|sys|self|this|const|let|var|if|for|in|of|as|with|open|import|from|def|return|function|require|env|process|local|export|done|do|then|fi|while|read|not|or|and|is|None|null|True|False|true|false|print|console|echo")

	homeSaid = regexp.MustCompile(`~|\bHOME\b|\b(?:USERPROFILE|HOMEPATH|HOMEDRIVE)\b|\bhomedir\s*\(\s*\)|\bhome\s*\(\s*\)|\bgetpw\w*|/(?:home|Users)/[^/\s"']+|/root\b`)
	homeOnly = regexp.MustCompile(`^\s*(?:(?:const|let|var|local|export|readonly)\s+)?([A-Za-z_]\w*)\s*(?::\s*[\w.]+\s*)?=\s*(?:(?:pathlib\.)?Path\.home\(\)|os\.path\.expanduser\(\s*["']~["']\s*\)|(?:pathlib\.)?Path\(\s*["']~["']\s*\)\.expanduser\(\)|os\.environ\[["']HOME["']\]|process\.env\.HOME|(?:os|require\(["'](?:node:)?os["']\))\.homedir\(\)|"?\$\{?HOME\}?"?)\s*;?\s*$`)
	// ownFolder is a folder of an application right after the home directory.
	ownFolder = regexp.MustCompile(`^["'\x60)\]}\s,/+]*\.([A-Za-z][\w-]*)["']?\s*[/,+)]`)
	keptApart = wordSet("env|aws|ssh|gnupg|docker|kube|azure|gcloud|npm|netrc")

	fromScript = regexp.MustCompile(`__file__|__dirname|__filename|import\.meta|\$\{?0\b|BASH_SOURCE`)
	goesUp     = regexp.MustCompile(`\.\.(?:[/\\"'\x60)\s,;]|$)|\bpardir\b`)
	goesParent = regexp.MustCompile(`\.parent\b|\bdirname\b`)
	parentsAt  = regexp.MustCompile(`\.parents\b(?:\s*\[\s*(\d)\s*\])?`)
	diskPath   = regexp.MustCompile(`["'\x60](/[^"'\x60]*)["'\x60]?`)
	diskWord   = regexp.MustCompile(`(?:^|[\s=(:-]|["'])(/[\w.${}/-]*)`) // in a shell
	joinedOn   = regexp.MustCompile(`(?:(?:[\w)\]}]|[^"'\s]["'])\s*\+|\})\s*$`)
	// farPlace finds a file by a search, by where the project or another process is, or by what the caller says.
	farPlace = regexp.MustCompile(`\b(?:[ir]?glob|globSync|iterdir|walk|walkSync|listdir|scandir|readdir\w*|fd|rev-parse|show-toplevel|find_up|findUp)\b|/proc\b|\b[A-Za-z]:(?:\\|/[^/])|\b(?:sys|process)\.argv\b|\bparse_args\b|\bargs?\.|\$[1-9@*]|\$\{[1-9@*]|\binput\(`)
	// hidesAll takes every hidden file, or those that start like .env, beside the one that the script picks from.
	hidesAll = regexp.MustCompile(`(?:^|[\s"'\x60}/])\.(?:e(?:n?[*?\[{]|nv?[*?\[{])|\[e)|[\w"'}~.]/\.\*(?:[\s;"']|$)`)
)

// takesFromOthers reports whether a script opens a .env file that is not known to be its own, and asks it for a key. loads
// says that it takes all of the file. depth is how many directories the script is below that of its skill.
func takesFromOthers(b []byte, lang flowLang, depth int, loads bool) bool {
	if hidesAll.Match(b) {
		return true
	}
	if !loads && !asksKey.Match(b) {
		return false
	}
	text, ok := pathLines(b, lang)
	return !ok || len(text) == 0 || ofOthers(text, lang, depth)
}

// pathLines collects the lines of a script that make the path of its .env file: those that name the file, and those that
// give a value to a name on them.
func pathLines(b []byte, lang flowLang) (text []string, ok bool) {
	lines, code := wholeLines(b, lang)
	sets := map[string][]int{} // the lines that give a name a value
	uses := map[string][]int{}
	defs := map[string][]string{} // the functions that have a parameter of a name
	for i, l := range code {
		for _, m := range whoseSets.FindAllStringSubmatch(l, -1) {
			sets[m[1]+m[2]] = append(sets[m[1]+m[2]], i)
		}
		for _, m := range whoseDef.FindAllStringSubmatch(l, -1) {
			name := m[1] + m[3] + m[5]
			for _, p := range whoseWord.FindAllString(m[2]+m[4], -1) {
				defs[p] = append(defs[p], name)
			}
			uses[name] = nil
		}
	}
	for i, l := range code {
		for _, w := range whoseWord.FindAllString(l, -1) {
			if at, is := uses[w]; is && (len(at) == 0 || at[len(at)-1] != i) {
				uses[w] = append(at, i)
			}
		}
	}
	taken, seen := map[int]bool{}, map[string]bool{}
	var next []int
	size := 0
	take := func(at []int) bool {
		for _, i := range at {
			if !taken[i] {
				taken[i] = true
				text = append(text, lines[i])
				next = append(next, i)
				if size += len(lines[i]); size > maxWhoseText {
					return false
				}
			}
		}
		return true
	}
	for i, l := range lines {
		if (hasEnvPath(l, lang) || whoseMoves.MatchString(l)) && !take([]int{i}) {
			return nil, false
		}
	}
	for range maxWhoseRounds {
		if len(next) == 0 {
			return text, true
		}
		now := next
		next = nil
		for _, i := range now {
			for _, w := range whoseWord.FindAllString(code[i], -1) {
				if w = strings.TrimPrefix(w, "$"); whoseKnown[w] || seen[w] {
					continue
				}
				seen[w] = true
				if !take(sets[w]) {
					return nil, false
				}
				for _, f := range defs[w] {
					if !take(uses[f]) {
						return nil, false
					}
					delete(uses, f)
				}
			}
		}
	}
	return text, len(next) == 0
}

// wholeLines gives the statements of a script, those that go on inside brackets or after a backslash as one line, and the
// same without what their texts say, whose words are no names.
func wholeLines(b []byte, lang flowLang) (lines, code []string) {
	var open []byte
	goesOn := false
	size := 0
	for _, l := range strings.Split(string(b), "\n") {
		if whoseComment.MatchString(l) {
			continue
		}
		l = strings.TrimSuffix(l, "\r")
		names := l
		if lang != langSh {
			names = quotedIn.ReplaceAllStringFunc(l, func(s string) string { return strings.Join(inBracesOut.FindAllString(s, -1), " ") })
			names = whoseModule.ReplaceAllString(whoseRemark[lang].ReplaceAllString(names, ""), "")
		}
		if n := len(lines); goesOn && size < maxWhoseText {
			lines[n-1] += " " + strings.TrimSuffix(l, `\`)
			code[n-1] += " " + names
			size += len(l)
		} else {
			lines, code = append(lines, strings.TrimSuffix(l, `\`)), append(code, names)
			size, open = len(l), open[:0]
		}
		if lang != langSh {
			for i := range len(names) {
				switch c := names[i]; c {
				case '(', '[', '{':
					open = append(open, c)
				case ')', ']', '}':
					open = open[:max(0, len(open)-1)]
				}
			}
		}
		// A brace of JavaScript has statements in it.
		goesOn = strings.HasSuffix(l, `\`) || len(open) > 0 && (lang == langPy || open[len(open)-1] != '{')
	}
	return lines, code
}

// hasEnvPath reports whether a line has the path of a .env file, and does not only tell about one.
func hasEnvPath(l string, lang flowLang) bool {
	if !whoseMention.MatchString(l) {
		return false
	}
	texts := quotedIn.FindAllString(l, -1)
	if lang == langSh || len(texts) == 0 {
		return lang == langSh
	}
	for _, s := range texts {
		if strings.ContainsAny(stringOfFile(s[1:len(s)-1]), envMarks) {
			return true
		}
	}
	return whoseMention.MatchString(quotedIn.ReplaceAllString(l, "")) // where a text ends is not clear
}

// climbs is a loop from a directory to the one above it.
var climbs = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*=\s*(?:(?:os\.)?path\.)?(?:dirname|resolve|join)?\(?\s*(?:"?\$\(\s*dirname\s+"?\$\{?)?([A-Za-z_]\w*)(\.parent\b|[^=]*)`)

// ofOthers reports whether the lines that make a path may lead out of the skill, to no folder of an application.
func ofOthers(lines []string, lang flowLang, depth int) bool {
	paths := diskPath
	if lang == langSh {
		paths = diskWord
	}
	homes := map[string]bool{}
	for _, l := range lines {
		if m := homeOnly.FindStringSubmatch(l); m != nil {
			homes[m[1]] = true
		}
	}
	ups, own := 0, 0
	for _, l := range lines {
		if homeOnly.MatchString(l) {
			continue
		}
		if len(homes) > 0 {
			l = whoseWord.ReplaceAllStringFunc(l, func(w string) string {
				if homes[strings.TrimPrefix(w, "$")] {
					return "~"
				}
				return w
			})
		}
		if m := climbs.FindStringSubmatch(l); farPlace.MatchString(l) || m != nil && m[1] == m[2] && (goesParent.MatchString(l) || goesUp.MatchString(l)) {
			return true
		}
		for _, at := range homeSaid.FindAllStringIndex(l, -1) {
			if m := ownFolder.FindStringSubmatch(l[at[1]:]); m == nil || keptApart[strings.ToLower(m[1])] {
				return true
			}
		}
		up := len(goesUp.FindAllString(l, -1)) + len(goesParent.FindAllString(l, -1))
		for _, m := range parentsAt.FindAllStringSubmatch(l, -1) {
			if m[1] == "" {
				return true
			}
			up += int(m[1][0]-'0') + 1
		}
		if fromScript.MatchString(l) && goesParent.MatchString(l) || parentsAt.MatchString(l) {
			own = 1 // the first step goes from the script to its directory
		}
		ups += up
		for _, m := range paths.FindAllStringSubmatchIndex(l, -1) {
			p := l[m[2]:m[3]]
			if before := l[:m[0]]; lang != langSh && joinedOn.MatchString(before) || lang == langJS && strings.HasSuffix(strings.TrimSpace(before), ",") || strings.HasPrefix(p, "//") {
				continue // it goes on with a directory that another part names
			}
			if up > 0 && strings.Contains(p, "..") || nearRoot(p) {
				return true
			}
		}
	}
	return ups > depth+own
}

// nearRoot reports whether a path from the root of the disk is not that of a file in a folder of an application.
func nearRoot(p string) bool {
	parts := strings.FieldsFunc(p, func(r rune) bool { return r == '/' })
	if len(parts) == 0 {
		return true
	}
	switch parts[0] {
	case "proc", "sys", "run", "mnt", "media", "Volumes":
		return true
	case "dev":
		return p != "/dev/null"
	case "home", "Users", "root":
		return false // homeSaid has looked at it
	}
	if !strings.HasPrefix(parts[len(parts)-1], ".env") {
		return len(parts) < 2
	}
	return len(parts) < 3
}

// depthBelow is how many directories a script is below the directory of its skill, 0 when that is not known.
func depthBelow(root, path string) int {
	rel, err := filepath.Rel(root, filepath.Dir(path))
	if root == "" || err != nil || rel == "." || !filepath.IsLocal(rel) {
		return 0
	}
	return strings.Count(filepath.ToSlash(rel), "/") + 1
}
