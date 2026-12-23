package domain

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

func TestParseJudgeClassIsExact(t *testing.T) {
	for _, ok := range []string{"normal", "suspicious", "malicious"} {
		if _, got := ParseJudgeClass(ok); !got {
			t.Errorf("%q should be a class", ok)
		}
	}
	for _, bad := range []string{"", "Malicious", " malicious", "malicious\n", "benign", "malicious or suspicious", "safe"} {
		if _, got := ParseJudgeClass(bad); got {
			t.Errorf("%q must not be a class", bad)
		}
	}
}

func TestOnlyMaliciousAndSuspiciousAddAFinding(t *testing.T) {
	if JudgeNormal.Detection() != "" {
		t.Error("a rating of normal adds no finding")
	}
	if JudgeSuspicious.Detection() != DetectionJudgedSuspicious || JudgeMalicious.Detection() != DetectionJudgedMalicious {
		t.Error("suspicious and malicious name their detections")
	}
}

func TestSecretFileNames(t *testing.T) {
	secret := []string{".env", ".env.local", ".ENV", "config/.env.production", "prod.env", "a.env.bak", ".envrc", "key.pem", "KEY.PEM", "server.key", "id_rsa", "id_ed25519",
		"id_rsa.pub", ".ssh/config", "x/.ssh/known_hosts", ".aws/credentials", "home/.aws/config", ".netrc", ".npmrc", ".pypirc", ".git-credentials", "keys/x.p12", "a.pfx",
		"store.jks", "wallet.dat", ".env.", ".env ", "id_rsa.", ".aws./credentials", "terraform.tfvars", "private_key.json", ".config/gcloud/creds.json", `dir\.env`,
		"SECRETS.JSON", "Login Data", "kube/.kube/config"}
	for _, p := range secret {
		if !SecretFile(p) {
			t.Errorf("%q should be secret-like", p)
		}
	}
	plain := []string{"SKILL.md", "scripts/run.py", "id_generator.py", "id_map.json", "environment.md", "env.py", "keyboard.md", "docs/monkey.txt", "pemfile.md", "README.md", "src/.gitignore", "idle.py"}
	for _, p := range plain {
		if SecretFile(p) {
			t.Errorf("%q should not be secret-like", p)
		}
	}
}

func TestHoldsPrivateKey(t *testing.T) {
	if !HoldsPrivateKey([]byte("text\n-----BEGIN OPENSSH PRIVATE KEY-----\nabc")) || !HoldsPrivateKey([]byte("-----BEGIN RSA PRIVATE KEY-----")) {
		t.Error("a private key block must be found")
	}
	// A key after a certificate, as a bundle holds them.
	if !HoldsPrivateKey([]byte("-----BEGIN CERTIFICATE-----\n" + strings.Repeat("MIIB", 30) + "\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nabc")) {
		t.Error("a private key after another block must be seen")
	}
	if HoldsPrivateKey([]byte("-----BEGIN CERTIFICATE-----\nabc")) || HoldsPrivateKey([]byte("no key here")) {
		t.Error("a certificate is not a private key")
	}
}

func TestCleanJudgeText(t *testing.T) {
	cases := map[string]string{
		"plain text":                    "plain text",
		"two\nlines\r\n and\ttabs":      "two lines and tabs",
		"escape \x1b[31mred\x1b[0m end": "escape [31mred [0m end",
		"bidi \u202eevil\u202c":         "bidi evil",
		"zero\u200bwidth":               "zero width",
		"  padded  ":                    "padded",
		"bad \xff utf8":                 "bad utf8",
		"sep\u2028line":                 "sep line",
	}
	for in, want := range cases {
		if got := CleanJudgeText(in, 100); got != want {
			t.Errorf("CleanJudgeText(%q) = %q, want %q", in, got, want)
		}
	}
	got := CleanJudgeText(strings.Repeat("a", 500), 50)
	if len([]rune(got)) != 53 || !strings.HasSuffix(got, "...") {
		t.Errorf("a long text is cut with an ellipsis: %q", got)
	}
	if strings.ContainsAny(CleanJudgeText("a\x00b\x07c\x7fd", 20), "\x00\x07\x7f") {
		t.Error("control characters must go")
	}
}

func TestPlanSendsSkillMDThenScriptsThenText(t *testing.T) {
	files := []SkillFile{{Path: "docs/notes.md", Size: 100}, {Path: "scripts/b.py", Size: 300}, {Path: "SKILL.md", Size: 900}, {Path: "scripts/a.sh", Size: 300}, {Path: "data.json", Size: 10}}
	p := PlanJudgePayload(files, 100_000, 0)
	var got []string
	for _, f := range p.Send {
		got = append(got, f.Path)
	}
	want := "SKILL.md,scripts/a.sh,scripts/b.py,data.json,docs/notes.md"
	if strings.Join(got, ",") != want {
		t.Errorf("order = %v, want %s", got, want)
	}
	if !p.SkillMD || p.InPart() {
		t.Errorf("nothing was left out: %+v", p)
	}
}

func TestPlanNamesEveryFileLeftOutAndNeverSendsSecretBinaryOrLinks(t *testing.T) {
	files := []SkillFile{
		{Path: "SKILL.md", Size: 100}, {Path: ".env", Size: 20}, {Path: "keys/server.pem", Size: 5}, {Path: "logo.png", Size: 50_000, Binary: true},
		{Path: "bin/tool", Size: 9, Link: true}, {Path: "big.txt", Size: 1_000_000}, {Path: "small.txt", Size: 10},
	}
	p := PlanJudgePayload(files, 1000, 0)
	sent := map[string]bool{}
	for _, f := range p.Send {
		sent[f.Path] = true
	}
	if !sent["SKILL.md"] || !sent["small.txt"] || len(sent) != 2 {
		t.Errorf("sent = %v", sent)
	}
	why := map[string]string{}
	for _, n := range p.NotSent {
		why[n.Path] = n.Reason
	}
	want := map[string]string{".env": NotSentSecret, "keys/server.pem": NotSentSecret, "logo.png": NotSentBinary, "bin/tool": NotSentLink, "big.txt": NotSentSize}
	for path, r := range want {
		if why[path] != r {
			t.Errorf("%s: reason %q, want %q", path, why[path], r)
		}
	}
	if !p.InPart() {
		t.Error("a plan with files left out is in part")
	}
	for _, n := range p.NotSent {
		if n.Size == 0 {
			t.Errorf("%s: the size is named too", n.Path)
		}
	}
}

func TestPlanDoesNotCutAFileAndFlagsASkillMDThatDoesNotFit(t *testing.T) {
	p := PlanJudgePayload([]SkillFile{{Path: "SKILL.md", Size: 10_000}, {Path: "a.py", Size: 10}}, 500, 0)
	if p.SkillMD {
		t.Error("a SKILL.md over the limit is not sent, whole or in part")
	}
	for _, f := range p.Send {
		if f.Path == "SKILL.md" {
			t.Error("SKILL.md must not be sent")
		}
	}
	// What the fixed parts of the request take counts against the limit.
	p = PlanJudgePayload([]SkillFile{{Path: "SKILL.md", Size: 100}}, 500, 480)
	if p.SkillMD {
		t.Error("the overhead leaves no room for SKILL.md")
	}
}

func TestPlanIsTheSameOnEveryRun(t *testing.T) {
	files := []SkillFile{{Path: "b.txt", Size: 5}, {Path: "a.txt", Size: 5}, {Path: "SKILL.md", Size: 5}, {Path: "skill.MD", Size: 7}}
	a, b := PlanJudgePayload(files, 1000, 0), PlanJudgePayload([]SkillFile{files[3], files[2], files[1], files[0]}, 1000, 0)
	for i := range a.Send {
		if a.Send[i].Path != b.Send[i].Path {
			t.Fatalf("order differs: %v vs %v", a.Send, b.Send)
		}
	}
}

func TestCountJudgments(t *testing.T) {
	js := []SkillJudgment{{Status: JudgeJudged}, {Status: JudgeJudged, Left: []NotSent{{Path: "x"}}}, {Status: JudgeRefused}, {Status: JudgeSkipped}, {Status: JudgeBudget}}
	c := CountJudgments(js)
	if c.Skills != 5 || c.ByStatus[JudgeJudged] != 2 || c.InPart != 1 || c.ByStatus[JudgeRefused] != 1 || c.ByStatus[JudgeBudget] != 1 {
		t.Errorf("%+v", c)
	}
}

// A UTF-16 file is read as UTF-8, where it can take half as many bytes again:
// the plan and the bound of a request count it so.
func TestUTF16FilesAreCountedAtThreeHalves(t *testing.T) {
	plain, wide := SkillFile{Path: "SKILL.md", Size: 1000}, SkillFile{Path: "SKILL.md", Size: 1000, UTF16: true}
	if plain.TextBytes() != 1000 || wide.TextBytes() != 1500 || (SkillFile{Size: 3, UTF16: true}).TextBytes() != 5 {
		t.Errorf("text bytes: %d %d", plain.TextBytes(), wide.TextBytes())
	}
	if FileBytesBound(wide)-FileBytesBound(plain) != 500 {
		t.Errorf("bound: %d %d", FileBytesBound(plain), FileBytesBound(wide))
	}
	// 1000 bytes (500 tokens and 40 for the frame) fit 600 tokens; 1500 bytes do not.
	if p := PlanJudgePayload([]SkillFile{plain}, 600, 0); !p.SkillMD {
		t.Errorf("the plain file fits: %+v", p)
	}
	if p := PlanJudgePayload([]SkillFile{wide}, 600, 0); p.SkillMD || len(p.NotSent) != 1 || p.NotSent[0].Reason != NotSentSize {
		t.Errorf("the wide file does not fit: %+v", p)
	}
}

// The worst fill bounds every plan of every part of a skill's files: a run
// holds back files that the plan of all of them sends, and a larger file
// then takes the room. It is the sum of the files when they all fit, and
// counts nothing for a file that fits no request.
func TestWorstFillBytesBoundsEveryPlanOfAnyPartOfTheFiles(t *testing.T) {
	sum := func(fs []SkillFile) int64 {
		var n int64
		for _, f := range fs {
			n += FileBytesBound(f)
		}
		return n
	}
	md, script, big := SkillFile{Path: "SKILL.md", Size: 1000}, SkillFile{Path: "scripts/a.sh", Size: 30_000}, SkillFile{Path: "notes.md", Size: 190_000}
	all := []SkillFile{md, script, big, {Path: "huge.txt", Size: 500_000}, {Path: ".env", Size: 50}, {Path: "logo.png", Size: 900, Binary: true}}
	const limit, spent = 100_000, 2000
	whole := sum(PlanJudgePayload(all, limit, spent).Send)
	without := sum(PlanJudgePayload([]SkillFile{md, big}, limit, spent).Send)
	worst := WorstFillBytes(all, limit, spent)
	if without <= whole {
		t.Fatalf("the fixture: holding back the script must make room for a larger file (%d, %d)", whole, without)
	}
	if worst < without || worst > sum([]SkillFile{md, script, big}) {
		t.Errorf("worst fill %d, the plan without the script %d, every file that can be sent %d", worst, without, sum([]SkillFile{md, script, big}))
	}
	if got, want := WorstFillBytes([]SkillFile{md, script}, limit, spent), sum([]SkillFile{md, script}); got != want {
		t.Errorf("files that all fit: %d, want their sum %d", got, want)
	}
	if got := WorstFillBytes([]SkillFile{{Path: "huge.txt", Size: 500_000}}, limit, spent); got != 0 {
		t.Errorf("a file that fits no request counts %d", got)
	}
	r := rand.New(rand.NewSource(7)) // #nosec G404 -- test data
	for range 300 {
		var files []SkillFile
		for i := range 2 + r.Intn(10) {
			files = append(files, SkillFile{Path: fmt.Sprintf("f%d%s", i, []string{".md", ".sh", ".txt"}[r.Intn(3)]), Size: int64(r.Intn(120_000)), UTF16: r.Intn(8) == 0})
		}
		worst := WorstFillBytes(files, limit, spent)
		for range 20 {
			var part []SkillFile
			for _, f := range files {
				if r.Intn(3) > 0 {
					part = append(part, f)
				}
			}
			// A run takes more room for its findings, never less.
			if got := sum(PlanJudgePayload(part, limit, spent+r.Intn(5000)).Send); got > worst {
				t.Fatalf("a plan of %d bytes passes the worst fill %d: %+v of %+v", got, worst, part, files)
			}
		}
	}
}
