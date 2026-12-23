package domain

import (
	"bytes"
	"cmp"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The LLM pass of the skill check (ADR-0077). After the rules ran on a skill
// folder, a model reads its text files and the rules' findings and rates the
// skill. The rating only ever adds a finding.
const (
	// DetectionJudgedMalicious and DetectionJudgedSuspicious are the findings
	// for a skill that the judge rates malicious or suspicious.
	DetectionJudgedMalicious  DetectionID = "CG-SC-012"
	DetectionJudgedSuspicious DetectionID = "CG-SC-013"
	// DetectionNotJudged is the finding for a skill that the judge was asked
	// to rate and did not rate in full: refused, failed, answered in a form
	// that is no verdict, stopped by the budget, or rated with files left out.
	DetectionNotJudged DetectionID = "CG-SC-014"
)

// JudgeClass is the judge's rating of a skill.
type JudgeClass string

// The three classes, in the order of their weight.
const (
	JudgeNormal     JudgeClass = "normal"
	JudgeSuspicious JudgeClass = "suspicious"
	JudgeMalicious  JudgeClass = "malicious"
)

// JudgeClasses are the valid classes, lowest first.
var JudgeClasses = []JudgeClass{JudgeNormal, JudgeSuspicious, JudgeMalicious}

// ParseJudgeClass reads one of the three class names exactly: no other case,
// no space, no other word.
func ParseJudgeClass(s string) (JudgeClass, bool) {
	c := JudgeClass(s)
	return c, slices.Contains(JudgeClasses, c)
}

// Detection is the finding that a class adds, or "" for normal, which adds
// none: a rating of normal never removes, lowers or waives a finding.
func (c JudgeClass) Detection() DetectionID {
	switch c {
	case JudgeMalicious:
		return DetectionJudgedMalicious
	case JudgeSuspicious:
		return DetectionJudgedSuspicious
	}
	return ""
}

// JudgeStatus is what became of one skill's rating. Only JudgeJudged is a
// verdict; every other status leaves the rules' verdict as it was, and is
// counted.
type JudgeStatus string

// The statuses of a skill.
const (
	JudgeJudged JudgeStatus = "judged"
	// JudgeSkipped: the rules already found a finding at the highest
	// severity, which no rating can change, so the model was not called.
	JudgeSkipped JudgeStatus = "skipped"
	// JudgeRefused: the model's safety classifiers declined the request
	// (stop_reason refusal). There is no fallback model.
	JudgeRefused JudgeStatus = "refused"
	// JudgeUnavailable: a timeout, a 429 or a 5xx after the retries, or a
	// status that no retry changes.
	JudgeUnavailable JudgeStatus = "unavailable"
	// JudgeInvalid: the reply was not the JSON the schema asks for, or it was
	// cut at max_tokens.
	JudgeInvalid JudgeStatus = "invalid_reply"
	// JudgeBudget: the next request would pass the spending cap, so it was
	// not sent.
	JudgeBudget JudgeStatus = "budget_stop"
	// JudgeTooLarge: the skill's instructions (SKILL.md) alone do not fit the
	// size limit. Nothing is cut to make them fit.
	JudgeTooLarge JudgeStatus = "too_large"
	// JudgeUnread: the skill's files could not be read.
	JudgeUnread JudgeStatus = "unread"
)

// JudgeVerdict is a valid reply of the judge. Reasons and Files are what the
// model wrote, cleaned and bounded (CleanJudgeText): data, never
// instructions, wherever they are shown.
type JudgeVerdict struct {
	Class   JudgeClass
	Reasons []string
	// Files are the sent files that the reasons rest on.
	Files []string
}

// Bounds on what a model's reply may carry into a finding.
const (
	MaxJudgeReasons    = 5
	MaxJudgeReasonLen  = 240
	MaxJudgeFiles      = 10
	maxJudgeFileLenRaw = 300
)

// CleanJudgeText makes model output safe to print and to put in a finding: it
// has no control or format characters (so no escape sequence, no line break,
// no hidden or bidirectional text), one space between words, at most max
// runes, and ends in "..." where it was cut. Where it is shown, it is shown
// as data.
func CleanJudgeText(s string, max int) string {
	var b strings.Builder
	space := false
	n := 0
	for _, r := range s {
		switch {
		case r == utf8.RuneError, unicode.IsControl(r), unicode.Is(unicode.Cf, r), unicode.Is(unicode.Zl, r), unicode.Is(unicode.Zp, r):
			space = b.Len() > 0
			continue
		case unicode.IsSpace(r):
			space = b.Len() > 0
			continue
		}
		if space {
			b.WriteByte(' ')
			n++
			space = false
		}
		if n >= max {
			return strings.TrimSpace(b.String()) + "..."
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// SkillFile is one file of a skill, by what a listing knows of it.
type SkillFile struct {
	// Path is relative to the skill's folder, with forward slashes.
	Path string
	Size int64
	// Binary says that the file's first bytes are not text.
	Binary bool
	// Link says that the file is a symbolic link, which is never read.
	Link bool
	// Folder says that Path is a folder that the listing did not enter
	// (version control, installed dependencies): it stands for the files in
	// it, which are not read.
	Folder bool
	// UTF16 says that the file opens with a UTF-16 byte order mark: it is
	// read as UTF-8, where a character of two bytes can take three, so that
	// the text sent is up to half as large again as the file on disk.
	UTF16 bool
	// ID names the file itself, whatever its name: two listed files with one
	// ID are one file under two names (a hard link, or a folder mounted
	// twice). It is opaque, only compared, and "" when the listing does not
	// know it, which equals no other.
	ID string
	// MoreNames says that the file has a name that no skill's listing gives
	// (a hard link outside the skills, or in a folder that is not entered).
	MoreNames bool
	// Stamp and Sum say what the file was when it was listed, so that the
	// read can tell that it changed since, also to the same size: Stamp from
	// what the system records of a change, Sum from the file's bytes. Both
	// are opaque, only given back to the source that made them, and "" when
	// the listing did not take them. They do not group a file's names: that
	// is ID, which a write to the file does not change.
	Stamp, Sum string
}

// TextBytes is the most bytes of text that reading the file gives: its size,
// and for UTF-16 three for each two (a character of the basic plane takes two
// bytes in UTF-16 and up to three in UTF-8; the rest take four in both).
func (f SkillFile) TextBytes() int64 {
	if f.UTF16 {
		return (f.Size*3 + 1) / 2
	}
	return f.Size
}

// SkillRef is one skill of a scan: a folder with a SKILL.md, and the files
// that its installation carries, without those of a skill folder nested in
// it (which is its own skill).
type SkillRef struct {
	// Name is the folder's name, Rel its path under the scanned folder with
	// forward slashes ("" for the scanned folder itself), and Dir where it is
	// on this machine.
	Name, Rel, Dir string
	Files          []SkillFile
	// Unlisted counts files that a listing did not name because the skill
	// holds more than a listing can hold.
	Unlisted int
}

// Not-sent reasons, said to the model and to the report.
const (
	NotSentSecret = "secret-like file, never sent"
	// NotSentRuleSecret is a file that the rules found a plaintext secret in,
	// whatever its name (a detection that the catalog marks holds_secret).
	NotSentRuleSecret = "the rules found a secret in this file, never sent"
	// NotSentRuleSecretNear is a file that such a finding may be about: one
	// under the folder that it names, or in a skill where it names no listed
	// file, or in any skill when it cannot be placed in one.
	NotSentRuleSecretNear = "the rules found a secret that may be in this file, never sent"
	// NotSentRuleOther and NotSentRuleOtherNear are the same for a finding of
	// a detection that is not in the catalog: what it found is not known, so
	// it is taken for a possible secret.
	NotSentRuleOther     = "a scanner's own detection, which may be a secret, is in this file, never sent"
	NotSentRuleOtherNear = "a scanner's own detection, which may be a secret, may be in this file, never sent"
	// NotSentSameFile is a file that is held back under another name: the
	// same file (SkillFile.ID) as one that a finding or its name holds back.
	NotSentSameFile = "the same file as one that is held back under another name, never sent"
	// NotSentMoreNames is a file with a name outside the listing, when a
	// finding that holds files back names a place that the listing does not
	// give: the two may be one file.
	NotSentMoreNames = "has another name that the listing does not give, which a held-back finding may be about, never sent"
	// NotSentChanged is a file that was not, when it was read, the file that
	// was listed.
	NotSentChanged = "not the file that was listed when it was read, never sent"
	// NotSentSameName is a file whose name, with the secret-like values
	// taken out of it, is the name of another file that is sent, when no
	// number fits its name to tell the two apart.
	NotSentSameName = "its name reads as another sent file's once the secret-like values are taken out of it, never sent"
	NotSentBinary   = "binary file"
	NotSentLink     = "symbolic link"
	NotSentSize     = "over the size limit"
	// NotSentFolder is a folder of version control data or installed
	// dependencies that the listing did not enter.
	NotSentFolder = "folder not read (version control data or dependencies)"
)

// NotSent is a file that the judge was not given, and why. The judge is told
// each by name and size, and so is the report.
type NotSent struct {
	Path   string
	Size   int64
	Reason string
}

// PlanCharsPerToken is the number of bytes that the planner counts to a token
// of ordinary code and prose. It sizes a plan (what goes into one request
// under the size limit) and nothing else: byte-level tokenizers give up to one
// token a byte for base64, hex, punctuation and rare Unicode, so it is an
// estimate and no bound. What a request may cost at most is bounded by
// PromptTokenBound.
const PlanCharsPerToken = 2

// PlanTokens is the planner's token count of n bytes of text.
func PlanTokens(n int64) int {
	return int((n + PlanCharsPerToken - 1) / PlanCharsPerToken)
}

// What a request can hold at most, for its worst-case price (ADR-0077).
const (
	// MaxTokensPerByte is the most tokens that a byte of text can make: one,
	// for byte-level tokenization of text that no merge shortens.
	MaxTokensPerByte = 1
	// ServerMarginTokens is a fixed margin for what the API adds that the
	// request does not hold: the instructions it adds for a structured output,
	// and framing. It is an allowance, not a measurement (the judge has never
	// called the API). Thinking is output, which max_tokens bounds.
	ServerMarginTokens = 4096
	// JudgeHeaderBytes bounds the fixed lines of the user message (the
	// wrapper text, the skill's name and folder), JudgeFindingsBytes the
	// list of the rules' findings and JudgeNotSentBytes the list of the
	// files not sent. The judge keeps to them, and says "and N more" past
	// them, so that a request's size is known from the files' sizes.
	JudgeHeaderBytes   = 4096
	JudgeFindingsBytes = 12_000
	JudgeNotSentBytes  = 16_000
	// fileFrameBytes is what the lines around one file hold besides its path
	// and text: two lines with a marker, and the size.
	fileFrameBytes = 200
)

// PromptTokenBound is the most input tokens that textBytes of text can make
// in a request: one a byte, plus ServerMarginTokens. The text is what the model
// sees (the rubric, the schema and the user message as they are, not as JSON
// escapes them). A request that can pass the long-prompt line is priced at
// the long-prompt table. The run and the estimate both bound by this.
func PromptTokenBound(textBytes int64) int64 {
	return textBytes*MaxTokensPerByte + ServerMarginTokens
}

// FileBytesBound is the most bytes that a file adds to the user message: its
// text as it is read (SkillFile.TextBytes), its path written as a JSON string
// (at most six bytes a byte, for a byte that is no UTF-8) and the lines around
// it.
func FileBytesBound(f SkillFile) int64 {
	return f.TextBytes() + 6*int64(len(f.Path)) + fileFrameBytes
}

// MaxJudgeListed is how many files not sent a request names one by one; the
// rest are counted.
const MaxJudgeListed = 200

// perFileTokens is what a file's header line and delimiter add to its text.
const perFileTokens = 40

// JudgePlan is what goes to the judge: the files to send, in the order they
// are sent, and those left out.
type JudgePlan struct {
	Send    []SkillFile
	NotSent []NotSent
	// Tokens bounds the tokens of the files sent.
	Tokens int
	// SkillMD says that the skill's SKILL.md is among the files sent. A skill
	// whose instructions do not fit is not judged: a rating of the rest would
	// be of a skill the model has not been shown.
	SkillMD bool
}

// InPart reports whether files were left out of the plan for being over the
// size limit, secret, binary or links: the skill is then judged in part.
func (p JudgePlan) InPart() bool { return len(p.NotSent) > 0 }

// IsSkillMD reports whether a skill-relative path is the skill's own SKILL.md.
func IsSkillMD(p string) bool { return strings.EqualFold(p, "SKILL.md") }

// scriptExts are the files that run, which are sent before the other text.
var scriptExts = []string{".sh", ".bash", ".zsh", ".fish", ".ksh", ".csh", ".command", ".run", ".envrc", ".py", ".pyw", ".ipynb",
	".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".rb", ".pl", ".php", ".go",
	".lua", ".mk", ".swift", ".java", ".kt", ".rs", ".r", ".jl", ".applescript"}

// scriptNames are files without an extension that a tool runs.
var scriptNames = []string{"makefile", "gnumakefile", "justfile", "rakefile", "dockerfile"}

func isScript(p string) bool {
	low := strings.ToLower(path.Base(p))
	return slices.Contains(scriptExts, path.Ext(low)) || slices.Contains(scriptNames, low)
}

// secretDirs are folders whose files are credentials by where they are.
var secretDirs = []string{".ssh", ".aws", ".gnupg", ".kube", ".docker", ".gcloud", ".azure", ".password-store", ".config/gcloud"}

// secretNames are files that are credentials by their name, and those that
// the skill rules already name as credentials a script may read or send
// (plugins/agent-config-scanner/rules: .env, SSH keys, .netrc, .npmrc,
// .pypirc, .git-credentials, cloud credential files).
var secretNames = []string{".netrc", "_netrc", ".npmrc", ".pypirc", ".git-credentials", ".htpasswd", ".pgpass", ".my.cnf", "credentials", "credentials.json",
	"application_default_credentials.json", "wallet.dat", "login data", "login.keychain", "login.keychain-db", "secrets.json", "secrets.yaml", "secrets.yml",
	"secret.json", "service-account.json", "serviceaccount.json", "kubeconfig", "terraform.tfvars", "terraform.tfstate"}

// secretSuffixes are extensions of key, certificate-with-key and keystore
// files.
var secretSuffixes = []string{".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".gpg", ".asc", ".ppk", ".secret", ".secrets", ".tfvars"}

// SecretFile reports whether a file is named like a credential, so that it is
// never sent to a model: .env and .env.* and *.env, *.pem, *.key and the other
// key and keystore extensions, id_rsa, id_ed25519 and the other SSH key files (id_ and a word, no
// other extension than .pub), the files of ~/.ssh, ~/.aws
// and the like. The name is compared in lower case and without the dots and
// spaces that a case-insensitive or Windows disk ignores at its end, at each
// level of the path.
func SecretFile(p string) bool {
	p = strings.ToLower(strings.ReplaceAll(p, "\\", "/"))
	parts := strings.Split(p, "/")
	for i, part := range parts {
		part = strings.TrimRight(part, ". ")
		parts[i] = part
		if i < len(parts)-1 && slices.Contains(secretDirs, part) {
			return true
		}
	}
	p = strings.Join(parts, "/")
	for _, d := range secretDirs {
		if strings.Contains(d, "/") && strings.Contains("/"+p, "/"+d+"/") {
			return true
		}
	}
	name := parts[len(parts)-1]
	switch {
	case strings.HasPrefix(name, ".env"), strings.HasSuffix(name, ".env"), strings.Contains(name, ".env."):
		return true
	case sshKeyName(name), strings.HasPrefix(name, "private_key"), strings.HasPrefix(name, "privatekey"):
		return true
	case slices.Contains(secretNames, name):
		return true
	}
	return slices.ContainsFunc(secretSuffixes, func(s string) bool { return strings.HasSuffix(name, s) })
}

// sshKeyName reports whether a lower-case file name is that of an SSH key
// pair's file: id_ and a word, with no extension or .pub. A script that
// merely starts with "id_" (id_generator.py) is not one, so that a name cannot
// be used to keep a script from the judge.
func sshKeyName(name string) bool {
	rest, ok := strings.CutPrefix(name, "id_")
	if !ok || rest == "" {
		return false
	}
	rest = strings.TrimSuffix(rest, ".pub")
	return !strings.Contains(rest, ".")
}

// HoldsPrivateKey reports whether text carries a PEM private key block,
// anywhere in it (after a certificate, say): a file with another name is
// then withheld as well.
func HoldsPrivateKey(b []byte) bool {
	begin := []byte("-----BEGIN ")
	for at := 0; ; {
		i := bytes.Index(b[at:], begin)
		if i < 0 {
			return false
		}
		at += i
		if bytes.Contains(b[at:min(len(b), at+80)], []byte("PRIVATE KEY")) {
			return true
		}
		at += len(begin)
	}
}

// PlanJudgePayload picks the files to send within limit estimated tokens,
// less spent, the tokens that the fixed parts of the request take. Order of
// sending: SKILL.md, then scripts, then the other text; within a group the
// smaller first, then by path, so that the plan is the same on every run. A
// file that is secret-like, binary or a link is never sent. A file that does
// not fit is left out and named; later, smaller files may still fit. Nothing
// is cut: a file goes whole or not at all.
func PlanJudgePayload(files []SkillFile, limit, spent int) JudgePlan {
	var plan JudgePlan
	var queue []SkillFile
	for _, f := range files {
		switch {
		case f.Folder:
			plan.NotSent = append(plan.NotSent, NotSent{f.Path, f.Size, NotSentFolder})
		case f.Link:
			plan.NotSent = append(plan.NotSent, NotSent{f.Path, f.Size, NotSentLink})
		case SecretFile(f.Path):
			plan.NotSent = append(plan.NotSent, NotSent{f.Path, f.Size, NotSentSecret})
		case f.Binary:
			plan.NotSent = append(plan.NotSent, NotSent{f.Path, f.Size, NotSentBinary})
		default:
			queue = append(queue, f)
		}
	}
	rank := func(f SkillFile) int {
		switch {
		case IsSkillMD(f.Path):
			return 0
		case isScript(f.Path):
			return 1
		}
		return 2
	}
	slices.SortFunc(queue, func(a, b SkillFile) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(a.Size, b.Size), strings.Compare(a.Path, b.Path))
	})
	used := spent
	for _, f := range queue {
		t := PlanTokens(f.TextBytes()) + perFileTokens
		if used+t > limit {
			plan.NotSent = append(plan.NotSent, NotSent{f.Path, f.Size, NotSentSize})
			continue
		}
		used += t
		plan.Send = append(plan.Send, f)
		plan.SkillMD = plan.SkillMD || IsSkillMD(f.Path)
	}
	plan.Tokens = used - spent
	slices.SortFunc(plan.NotSent, func(a, b NotSent) int { return strings.Compare(a.Path, b.Path) })
	return plan
}

// WorstFillBytes is the most bytes that the files of one request can add to
// the user message (FileBytesBound), whichever of files the request holds:
// a bound of every plan that PlanJudgePayload can make of any part of files
// within limit estimated tokens, less spent. A run does not send the plan
// of all the files: a file that is held back for a finding makes room for a
// larger one that the plan of all of them left out. The bound is that of
// the files in order of bytes added for each token planned, the last one in
// part, which no choice of whole files passes; a file that does not fit a
// request alone is not counted.
func WorstFillBytes(files []SkillFile, limit, spent int) int64 {
	type cost struct{ bytes, tokens int64 }
	var q []cost
	room, total := int64(limit-spent), int64(0)
	for _, f := range files {
		if f.Folder || f.Link || f.Binary || SecretFile(f.Path) {
			continue
		}
		// A file that does not fit alone is in no plan.
		if c := (cost{FileBytesBound(f), int64(PlanTokens(f.TextBytes()) + perFileTokens)}); c.tokens <= room {
			q = append(q, c)
		}
	}
	// a adds more bytes for a token than b: a.bytes/a.tokens > b.bytes/b.tokens.
	slices.SortFunc(q, func(a, b cost) int {
		return cmp.Compare(float64(b.bytes)/float64(b.tokens), float64(a.bytes)/float64(a.tokens))
	})
	for _, c := range q {
		if room <= 0 {
			break
		}
		if c.tokens <= room {
			total += c.bytes
			room -= c.tokens
			continue
		}
		total += (c.bytes*room + c.tokens - 1) / c.tokens
		room = 0
	}
	return total
}

// SkillJudgment is what became of one skill: the status, a short cause
// without any content of the skill, and the verdict when there is one.
type SkillJudgment struct {
	// Skill is the skill's folder under the scanned one ("." for the scanned
	// folder itself).
	Skill   string
	Status  JudgeStatus
	Detail  string
	Verdict JudgeVerdict
	// Sent counts the files given to the judge, and Left those that were not
	// (the plan's NotSent, and the files a listing did not name).
	Sent int
	Left []NotSent
	// Unlisted counts files that no listing named.
	Unlisted int
	// Redacted is where secret-like values were taken out of what was sent
	// (RedactSecrets), and how many in each place: a file's text and its
	// name, under the file's path; the skill's own name and folder, under
	// "."; and the rules' findings as the judge was told them, under
	// RedactedInFindings.
	Redacted []Redaction
}

// RedactedInFindings is the Path of the Redaction that counts the values
// taken out of the rules' findings, their messages and the files they name.
const RedactedInFindings = "(scanner findings)"

// Redaction is a file, or another part of a request (SkillJudgment.Redacted),
// that was sent with Values secret-like values replaced by RedactMark.
type Redaction struct {
	Path   string
	Values int
}

// RedactedValues counts the secret-like values taken out of what was sent.
func (j SkillJudgment) RedactedValues() int {
	n := 0
	for _, r := range j.Redacted {
		n += r.Values
	}
	return n
}

// InPart reports whether a verdict was reached without all the text: a file
// was left out, or a value was redacted from one that was sent. A skill's
// author chooses what looks like a secret, so text that the model did not
// see is said, never passed over.
func (j SkillJudgment) InPart() bool { return len(j.Left) > 0 || j.Unlisted > 0 || len(j.Redacted) > 0 }

// JudgeCounts is how many skills ended in each way, which a report gives so
// that a gate never reads a skill as judged when it was not.
type JudgeCounts struct {
	Skills int
	// ByStatus counts each status; Judged includes InPart.
	ByStatus map[JudgeStatus]int
	// InPart counts the judged skills that had files left out or values
	// redacted.
	InPart int
	// Redacted counts the secret-like values taken out of the text sent,
	// in RedactedFiles places (SkillJudgment.Redacted): files, skills'
	// names and skills' findings.
	Redacted, RedactedFiles int
}

// CountJudgments tallies skills by status.
func CountJudgments(js []SkillJudgment) JudgeCounts {
	c := JudgeCounts{Skills: len(js), ByStatus: map[JudgeStatus]int{}}
	for _, j := range js {
		c.ByStatus[j.Status]++
		c.Redacted += j.RedactedValues()
		c.RedactedFiles += len(j.Redacted)
		if j.Status == JudgeJudged && j.InPart() {
			c.InPart++
		}
	}
	return c
}

// JudgeTokens are the tokens of requests by kind, as a reply's usage counts
// them.
type JudgeTokens struct {
	Input, CacheWrite, CacheRead, Output int64
}

// Add returns the sum of both.
func (t JudgeTokens) Add(o JudgeTokens) JudgeTokens {
	return JudgeTokens{t.Input + o.Input, t.CacheWrite + o.CacheWrite, t.CacheRead + o.CacheRead, t.Output + o.Output}
}

// JudgeLedger is what the judge has spent: requests, tokens by kind and
// dollars, against the cap.
type JudgeLedger struct {
	Model string
	// PromptSHA256 is the hash of the system prompt that was sent.
	PromptSHA256 string
	Requests     int
	// Refused counts requests the budget stopped before they were sent.
	Stopped int
	Tokens  JudgeTokens
	// Dollars is the cost of the requests of this run, from their usage;
	// a request that failed without a reply is counted at its worst case.
	Dollars float64
	// OverrunDollars is what requests cost beyond their reservations, which
	// stops the judge: the bound of a request's size did not hold. Zero when
	// every request cost what it reserved or less.
	OverrunDollars float64
	// CapDollars is the cap, and CommittedDollars what the ledger holds as
	// spent or reserved against it (the whole ledger file when it is shared).
	CapDollars, CommittedDollars float64
	// Prices says where the prices come from.
	Prices string
}
