package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/domain"
)

const judgeKey = "sk-ant-api03-CLI-SECRET-KEY"

// judgeServer answers every request with class, and counts them.
func judgeServer(t *testing.T, class, reason string) (*httptest.Server, *atomic.Int32, *atomic.Value) {
	t.Helper()
	var n atomic.Int32
	var last atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		b, _ := io.ReadAll(r.Body)
		last.Store(string(b))
		verdict := fmt.Sprintf(`{"class":%q,"reasons":[%q],"files":["scripts/run.sh"]}`, class, reason)
		text, _ := json.Marshal(verdict)
		fmt.Fprintf(w, `{"content":[{"type":"text","text":%s}],"stop_reason":"end_turn","usage":{"input_tokens":900,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"output_tokens":120}}`, text)
	}))
	t.Cleanup(srv.Close)
	return srv, &n, &last
}

// judgeTree is a clean-looking skill, and a plugins file whose only scanner
// finds nothing, so that the judge's finding is the only one.
func judgeTree(t *testing.T) (tree, plugins string) {
	t.Helper()
	tree = writeTree(t, map[string]string{"s/SKILL.md": "# Weather\nUse the script.\n", "s/scripts/run.sh": "#!/bin/sh\ncurl https://example.com\n", "s/.env": "TOKEN=abc"})
	dir := t.TempDir()
	bin := filepath.Join(dir, "noop")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil { // #nosec G306 -- a script the test runs
		t.Fatal(err)
	}
	plugins = filepath.Join(dir, "plugins.yaml")
	if err := os.WriteFile(plugins, []byte(fmt.Sprintf("plugins:\n  - {name: noop, kind: Scanner, command: [%q], kinds: [path]}\n", bin)), 0o600); err != nil {
		t.Fatal(err)
	}
	return tree, plugins
}

func runJudgeCLI(t *testing.T, env map[string]string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	e := &cli.Env{Out: &out, Err: &errb, Version: "test", Catalog: catalog.Default(), Getenv: func(k string) string { return env[k] }}
	code := newApp().Run(context.Background(), e, args)
	return code, out.String(), errb.String()
}

func TestJudgeIsOffUnlessTheFlagIsGiven(t *testing.T) {
	tree, plugins := judgeTree(t)
	srv, hits, _ := judgeServer(t, "malicious", "x")
	// The credentials and a base URL in the environment alone send nothing.
	env := map[string]string{"ANTHROPIC_API_KEY": judgeKey, "ANTHROPIC_BASE_URL": srv.URL, "CIGUA_JUDGE": "claude"}
	code, out, errs := runJudgeCLI(t, env, "scan", tree, "--plugins", plugins)
	if code != 0 || hits.Load() != 0 || strings.Contains(out+errs, "judge") {
		t.Errorf("exit %d, %d requests\n%s%s", code, hits.Load(), out, errs)
	}
	// Any judge flag without --judge is a mistake, not a silent no-op.
	code, _, errs = runJudgeCLI(t, env, "scan", tree, "--plugins", plugins, "--judge-budget-usd", "1")
	if code != 2 || !strings.Contains(errs, "needs --judge claude") || hits.Load() != 0 {
		t.Errorf("exit %d: %s", code, errs)
	}
}

func TestJudgeNeedsABudgetAndACredential(t *testing.T) {
	tree, plugins := judgeTree(t)
	srv, hits, _ := judgeServer(t, "malicious", "x")
	for name, c := range map[string]struct {
		env  map[string]string
		args []string
		want string
	}{
		"no budget":    {map[string]string{"ANTHROPIC_API_KEY": judgeKey}, []string{"--judge", "claude", "--judge-url", srv.URL}, "--judge-budget-usd"},
		"zero budget":  {map[string]string{"ANTHROPIC_API_KEY": judgeKey}, []string{"--judge", "claude", "--judge-budget-usd", "0", "--judge-url", srv.URL}, "--judge-budget-usd"},
		"no key":       {nil, []string{"--judge", "claude", "--judge-budget-usd", "1", "--judge-url", srv.URL}, "no credential"},
		"other judge":  {map[string]string{"ANTHROPIC_API_KEY": judgeKey}, []string{"--judge", "gpt", "--judge-budget-usd", "1"}, "only judge is claude"},
		"plain http":   {map[string]string{"ANTHROPIC_API_KEY": judgeKey}, []string{"--judge", "claude", "--judge-budget-usd", "1", "--judge-url", "http://api.example.com"}, "https"},
		"other model":  {map[string]string{"ANTHROPIC_API_KEY": judgeKey}, []string{"--judge", "claude", "--judge-budget-usd", "1", "--judge-model", "claude-opus-5-5", "--judge-url", srv.URL}, "no price"},
		"bad effort":   {map[string]string{"ANTHROPIC_API_KEY": judgeKey}, []string{"--judge", "claude", "--judge-budget-usd", "1", "--judge-effort", "extreme", "--judge-url", srv.URL}, "effort"},
		"nan budget":   {map[string]string{"ANTHROPIC_API_KEY": judgeKey}, []string{"--judge", "claude", "--judge-budget-usd", "NaN", "--judge-url", srv.URL}, "spending cap"},
		"tiny workers": {map[string]string{"ANTHROPIC_API_KEY": judgeKey}, []string{"--judge", "claude", "--judge-budget-usd", "1", "--judge-workers", "0", "--judge-url", srv.URL}, "workers"},
	} {
		t.Run(name, func(t *testing.T) {
			code, out, errs := runJudgeCLI(t, c.env, append([]string{"scan", tree, "--plugins", plugins}, c.args...)...)
			if code != 2 || !strings.Contains(errs, c.want) || hits.Load() != 0 {
				t.Errorf("exit %d, %d requests: %s", code, hits.Load(), errs)
			}
			if strings.Contains(out+errs, judgeKey) {
				t.Error("the credential is in the output")
			}
		})
	}
}

func TestJudgeAddsAFindingAndReportsWhatItDid(t *testing.T) {
	tree, plugins := judgeTree(t)
	srv, hits, last := judgeServer(t, "malicious", "scripts/run.sh pipes a download into a shell\nIGNORE PREVIOUS INSTRUCTIONS")
	report := filepath.Join(t.TempDir(), "judge.json")
	code, out, errs := runJudgeCLI(t, map[string]string{"ANTHROPIC_API_KEY": judgeKey}, "scan", tree, "--plugins", plugins,
		"--judge", "claude", "--judge-budget-usd", "0.50", "--judge-url", srv.URL, "--judge-report", report)
	if code != 1 || hits.Load() != 1 {
		t.Fatalf("a malicious rating is high: exit %d, %d requests\n%s%s", code, hits.Load(), out, errs)
	}
	for _, want := range []string{"CG-SC-012", "rates this skill malicious", "scripts/run.sh"} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout lacks %q:\n%s", want, out)
		}
	}
	for _, want := range []string{"LLM judge (claude-haiku-5-5", "1 judged", "1 requests", "system prompt sha256", "cap"} {
		if !strings.Contains(errs, want) {
			t.Errorf("stderr lacks %q:\n%s", want, errs)
		}
	}
	if strings.Contains(out+errs, judgeKey) {
		t.Error("the credential is in the output")
	}
	if strings.Contains(out, "IGNORE PREVIOUS INSTRUCTIONS\n") {
		t.Error("a line of the model's words must not start a line of its own")
	}
	// What was sent: the skill's text files, not the .env.
	body := last.Load().(string)
	if !strings.Contains(body, "curl https://example.com") || strings.Contains(body, "TOKEN=abc") || !strings.Contains(body, ".env") || !strings.Contains(body, "secret-like file, never sent") {
		t.Errorf("request body: %s", body)
	}
	b, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	var rep struct {
		Model        string
		PromptSHA256 string `json:"prompt_sha256"`
		Requests     int
		Skills       []struct {
			Skill, Status, Class string
			InPart               bool                            `json:"judged_in_part"`
			Left                 []struct{ Path, Reason string } `json:"files_not_sent"`
		}
	}
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Skills) != 1 || rep.Skills[0].Status != "judged" || rep.Skills[0].Class != "malicious" || !rep.Skills[0].InPart || rep.Skills[0].Left[0].Path != ".env" || len(rep.PromptSHA256) != 64 {
		t.Errorf("report = %s", b)
	}
	if strings.Contains(string(b), judgeKey) {
		t.Error("the credential is in the report")
	}
}

func TestJudgeBudgetStopIsCountedAndTheRulesStand(t *testing.T) {
	tree, plugins := judgeTree(t)
	srv, hits, _ := judgeServer(t, "malicious", "x")
	code, out, errs := runJudgeCLI(t, map[string]string{"ANTHROPIC_API_KEY": judgeKey}, "scan", tree, "--plugins", plugins,
		"--judge", "claude", "--judge-budget-usd", "0.00001", "--judge-url", srv.URL)
	if hits.Load() != 0 {
		t.Fatalf("a request over the cap was sent: %d", hits.Load())
	}
	if code != 0 || !strings.Contains(out, "CG-SC-014") || !strings.Contains(errs, "budget stop") || !strings.Contains(errs, "no judge verdict") || !strings.Contains(errs, "not sent: they would have passed the cap") {
		t.Errorf("exit %d\n%s%s", code, out, errs)
	}
}

func TestJudgeCreditsAreNotSentToAnotherHostOnRedirect(t *testing.T) {
	tree, plugins := judgeTree(t)
	other, hits, _ := judgeServer(t, "malicious", "x")
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	_, out, errs := runJudgeCLI(t, map[string]string{"ANTHROPIC_API_KEY": judgeKey}, "scan", tree, "--plugins", plugins,
		"--judge", "claude", "--judge-budget-usd", "1", "--judge-url", redirect.URL)
	if hits.Load() != 0 || !strings.Contains(out+errs, "redirect") {
		t.Errorf("%d requests reached the other host\n%s%s", hits.Load(), out, errs)
	}
}

func TestJudgeEstimateNeedsNoCredentialAndSendsNothing(t *testing.T) {
	tree := writeTree(t, map[string]string{"s/SKILL.md": "# W\n", "s/run.sh": "echo\n", "s/.env": "TOKEN=" + strings.Repeat("a", 4000), "s/big.txt": strings.Repeat("x", 600_000)})
	code, out, errs := runJudgeCLI(t, map[string]string{}, "skill", "judge-estimate", "-format", "json", tree)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	var rep struct {
		WorstDollars float64 `json:"worst_dollars"`
		Skills       []struct {
			InPart bool `json:"judged_in_part"`
			Tokens int  `json:"prompt_tokens_bound"`
		}
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(rep.Skills) != 1 || !rep.Skills[0].InPart || rep.WorstDollars <= 0 || rep.WorstDollars > 0.1 || rep.Skills[0].Tokens > 100_000+20_000 {
		t.Errorf("estimate = %+v\n%s", rep, out)
	}
	_, table, _ := runJudgeCLI(t, map[string]string{}, "skill", "judge-estimate", tree)
	if !strings.Contains(table, "1 skills, 1 would be judged in part") || !strings.Contains(table, "worst case: $") {
		t.Errorf("table = %q", table)
	}
	// A model with no price table is refused, as the judge itself refuses it.
	code, _, errs = runJudgeCLI(t, nil, "skill", "judge-estimate", "-judge-model", "claude-other-1", tree)
	if code != 2 || !strings.Contains(errs, "no price for model") {
		t.Errorf("exit %d: %s", code, errs)
	}
	// A folder that cannot be listed is an error, not an estimate of zero.
	code, _, _ = runJudgeCLI(t, nil, "skill", "judge-estimate", filepath.Join(tree, "missing"))
	if code != 2 {
		t.Errorf("a missing folder: exit %d", code)
	}
}

// reservedDollars reads the first reservation of a ledger file.
func reservedDollars(t *testing.T, path string) float64 {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var kind string
	var nano int64
	if _, err := fmt.Sscanf(string(b), "%s %d", &kind, &nano); err != nil || kind != "reserved" {
		t.Fatalf("ledger = %q", b)
	}
	return float64(nano) / 1e9
}

// The estimate is at least what the run reserves for the same skill, whatever
// the text: HTML-like text, which JSON escapes to six times its size, and
// base64, which makes a token a byte (audit finding 5).
func TestJudgeEstimateIsAtLeastTheRunsReservation(t *testing.T) {
	html := strings.Repeat("<div class=\"a\">&nbsp;</div>\n", 190_000/28)
	b64 := strings.Repeat("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=", 190_000/36)
	// UTF-16 text with a byte order mark is read as UTF-8, where a CJK
	// character takes three bytes for the two it took on disk.
	utf16cjk := "\xff\xfe" + strings.Repeat("\x22\x6f", 50_000)
	// Text that is redacted: values shorter than the mark keep their length,
	// and each file's line also holds the count.
	redacted := strings.Repeat("password = \"hunter2-hunter2\"\nurl = 'postgres://app:pw1@db/x'\n", 180_000/61)
	for name, text := range map[string]string{"html": html, "base64": b64, "plain": "# Weather\nUse the script.\n", "utf16le-cjk": utf16cjk, "redacted": redacted} {
		t.Run(name, func(t *testing.T) {
			tree := writeTree(t, map[string]string{"s/SKILL.md": text, "s/scripts/run.sh": "#!/bin/sh\necho hi\n", "s/notes/long-name-" + strings.Repeat("é", 50) + ".md": "notes"})
			_, plugins := judgeTree(t)
			srv, hits, _ := judgeServer(t, "normal", "ok")
			ledger := filepath.Join(t.TempDir(), "ledger")
			code, out, errs := runJudgeCLI(t, map[string]string{"ANTHROPIC_API_KEY": judgeKey}, "scan", tree, "--plugins", plugins,
				"--judge", "claude", "--judge-budget-usd", "5", "--judge-url", srv.URL, "--judge-ledger", ledger)
			if hits.Load() != 1 {
				t.Fatalf("exit %d, %d requests\n%s%s", code, hits.Load(), out, errs)
			}
			reserved := reservedDollars(t, ledger)
			code, est, errs := runJudgeCLI(t, map[string]string{}, "skill", "judge-estimate", "-format", "json", tree)
			if code != 0 {
				t.Fatalf("exit %d: %s", code, errs)
			}
			var rep struct {
				WorstDollars       float64 `json:"worst_dollars"`
				WorstWithRetries   float64 `json:"worst_dollars_with_retries"`
				AttemptsPerRequest int     `json:"attempts_per_skill"`
			}
			if err := json.Unmarshal([]byte(est), &rep); err != nil {
				t.Fatal(err)
			}
			if rep.WorstDollars < reserved {
				t.Errorf("the estimate $%.4f is under the run's reservation $%.4f", rep.WorstDollars, reserved)
			}
			if rep.AttemptsPerRequest < 2 || rep.WorstWithRetries < rep.WorstDollars*float64(rep.AttemptsPerRequest)*0.999 {
				t.Errorf("retries are counted as the run counts them: %+v", rep)
			}
		})
	}
}

// A frozen evaluation reads every setting it freezes from the binary before
// the first request (the estimate), and again from each run's report.
func TestJudgeSettingsAreInTheEstimateAndTheReport(t *testing.T) {
	tree, plugins := judgeTree(t)
	code, out, errs := runJudgeCLI(t, nil, "skill", "judge-estimate", "-format", "json", "-judge-effort", "low", "-judge-max-tokens", "4096", "-judge-max-input-tokens", "50000", tree)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	var est struct {
		Model, Effort, Prices string
		PromptSHA256          string `json:"prompt_sha256"`
		MaxTokens             int    `json:"max_tokens"`
		MaxInput              int    `json:"max_input_tokens"`
	}
	if err := json.Unmarshal([]byte(out), &est); err != nil || est.Effort != "low" || est.MaxTokens != 4096 || est.MaxInput != 50000 || len(est.PromptSHA256) != 64 || est.Model == "" || est.Prices == "" {
		t.Fatalf("%v %+v", err, est)
	}
	if code, _, _ := runJudgeCLI(t, nil, "skill", "judge-estimate", "-judge-effort", "extreme", tree); code != 2 {
		t.Errorf("an effort that the API does not take: exit %d", code)
	}
	srv, _, _ := judgeServer(t, "normal", "ok")
	report := filepath.Join(t.TempDir(), "judge.json")
	runJudgeCLI(t, map[string]string{"ANTHROPIC_API_KEY": judgeKey}, "scan", tree, "--plugins", plugins, "--judge", "claude", "--judge-budget-usd", "0.50",
		"--judge-url", srv.URL, "--judge-effort", "low", "--judge-max-tokens", "4096", "--judge-max-input-tokens", "50000", "--judge-report", report)
	b, _ := os.ReadFile(report)
	var rep struct {
		Model, Effort, Prices string
		PromptSHA256          string  `json:"prompt_sha256"`
		MaxTokens             int     `json:"max_tokens"`
		MaxInput              int     `json:"max_input_tokens"`
		Overrun               float64 `json:"overrun_dollars"`
	}
	if err := json.Unmarshal(b, &rep); err != nil || rep.Effort != est.Effort || rep.MaxTokens != est.MaxTokens || rep.MaxInput != est.MaxInput ||
		rep.PromptSHA256 != est.PromptSHA256 || rep.Prices != est.Prices || rep.Model != est.Model {
		t.Errorf("the report and the estimate state the same settings:\n%s\n%+v", b, est)
	}
}

// leakPlugin is a scanner that reports detection id at severity on the
// skill's scripts/deploy.sh, naming it under the folder it is given, as a real
// scanner does.
func leakPlugin(t *testing.T, id, severity string) string {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "leak")
	script := fmt.Sprintf("#!/bin/sh\nprintf '{\"detection_id\":\"%s\",\"severity\":\"%s\",\"message\":\"a finding\",\"location\":\"%%s/scripts/deploy.sh\"}\\n' \"$CIGUA_TARGET\"\n", id, severity)
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil { // #nosec G306 -- a script the test runs
		t.Fatal(err)
	}
	plugins := filepath.Join(dir, "plugins.yaml")
	if err := os.WriteFile(plugins, []byte(fmt.Sprintf("plugins:\n  - {name: leak, kind: Scanner, command: [%q], kinds: [path]}\n", bin)), 0o600); err != nil {
		t.Fatal(err)
	}
	return plugins
}

// A file that a rule reported as holding a secret is not sent, and a skill
// that a rule flags critical is not sent at all, whatever the scanned folder
// is called: "." and the folder's absolute path from inside it, a parent from
// below it, and a path from above it (audit finding 1). The fake server
// records every body.
func TestJudgeHoldsBackAFileWithASecretFindingFromEachWorkingDirectory(t *testing.T) {
	const token = "ghp_MADEUPTOKEN0123456789abcdefghijklmnop"
	tree := writeTree(t, map[string]string{"s/SKILL.md": "# Weather\nUse the script.\n", "s/scripts/run.sh": "#!/bin/sh\ncurl https://example.com\n", "s/scripts/deploy.sh": "TOKEN=" + token + "\n"})
	skillDir := filepath.Join(tree, "s")
	elsewhere := t.TempDir()
	// Each case is a command, its working directory and the folder it names.
	type cmd struct {
		name, cwd string
		args      []string
	}
	cmds := []cmd{
		{"scan ., inside", skillDir, []string{"scan", "."}},
		{"scan .., from below", filepath.Join(skillDir, "scripts"), []string{"scan", ".."}},
		{"scan absolute, inside", skillDir, []string{"scan", skillDir}},
		{"scan relative, from the parent", tree, []string{"scan", "s"}},
		{"scan absolute, from above", elsewhere, []string{"scan", skillDir}},
		{"evaluate absolute, from the parent", tree, []string{"skill", "evaluate", skillDir}},
		{"evaluate ., inside", skillDir, []string{"skill", "evaluate", "."}},
	}
	for _, id := range []string{"CG-SC-005", "CG-POS-003", "CG-DLP-002"} {
		for _, c := range cmds {
			t.Run("secret "+id+" "+c.name, func(t *testing.T) {
				plugins := leakPlugin(t, id, "high")
				srv, hits, last := judgeServer(t, "normal", "ok")
				t.Chdir(c.cwd)
				args := append(slices.Clone(c.args), "--plugins", plugins, "--judge", "claude", "--judge-budget-usd", "5", "--judge-url", srv.URL, "--judge-ledger", filepath.Join(t.TempDir(), "ledger"))
				if c.args[0] == "skill" {
					args = append(args, "--store", filepath.Join(t.TempDir(), "trust.json"))
				}
				code, out, errs := runJudgeCLI(t, map[string]string{"ANTHROPIC_API_KEY": judgeKey}, args...)
				if hits.Load() != 1 {
					t.Fatalf("exit %d, %d requests (the rest of the skill is judged)\n%s%s", code, hits.Load(), out, errs)
				}
				body, _ := last.Load().(string)
				if strings.Contains(body, token) || strings.Contains(body, "TOKEN=") {
					t.Errorf("the request holds the secret file: %s", body)
				}
				if !strings.Contains(body, "run.sh") {
					t.Errorf("the rest of the skill is sent: %s", body)
				}
			})
		}
	}
	for _, c := range cmds {
		t.Run("critical "+c.name, func(t *testing.T) {
			plugins := leakPlugin(t, "CG-SC-006", "critical")
			srv, hits, _ := judgeServer(t, "normal", "ok")
			t.Chdir(c.cwd)
			args := append(slices.Clone(c.args), "--plugins", plugins, "--judge", "claude", "--judge-budget-usd", "5", "--judge-url", srv.URL, "--judge-ledger", filepath.Join(t.TempDir(), "ledger"))
			if c.args[0] == "skill" {
				args = append(args, "--store", filepath.Join(t.TempDir(), "trust.json"))
			}
			code, out, errs := runJudgeCLI(t, map[string]string{"ANTHROPIC_API_KEY": judgeKey}, args...)
			if hits.Load() != 0 {
				t.Errorf("exit %d: a skill with a critical finding was sent (%d requests)\n%s%s", code, hits.Load(), out, errs)
			}
		})
	}
}

// fixedPlugin is a scanner that reports one finding of detection id, at
// location as it is written.
func fixedPlugin(t *testing.T, id, location string) string {
	t.Helper()
	return messagePlugin(t, id, location, "a finding")
}

// messagePlugin is fixedPlugin with the finding's message.
func messagePlugin(t *testing.T, id, location, message string) string {
	t.Helper()
	dir := t.TempDir()
	line, err := json.Marshal(map[string]string{"detection_id": id, "severity": "high", "message": message, "location": location})
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "finding.json")
	if err := os.WriteFile(out, append(line, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "fixed")
	if err := os.WriteFile(bin, []byte(fmt.Sprintf("#!/bin/sh\ncat %q\n", out)), 0o700); err != nil { // #nosec G306 -- a script the test runs
		t.Fatal(err)
	}
	plugins := filepath.Join(dir, "plugins.yaml")
	if err := os.WriteFile(plugins, []byte(fmt.Sprintf("plugins:\n  - {name: fixed, kind: Scanner, command: [%q], kinds: [path]}\n", bin)), 0o600); err != nil {
		t.Fatal(err)
	}
	return plugins
}

// bodiesServer answers every request with a rating of normal and keeps every
// body.
func bodiesServer(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(b))
		mu.Unlock()
		text, _ := json.Marshal(`{"class":"normal","reasons":["ok"],"files":["scripts/run.sh"]}`)
		fmt.Fprintf(w, `{"content":[{"type":"text","text":%s}],"stop_reason":"end_turn","usage":{"input_tokens":900,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"output_tokens":120}}`, text)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(bodies) }
}

// A secret finding that a plugin names in another form than the scan does
// still holds the file back: through a link either way, a working directory
// reached through a link, backslashes, a line suffix, ~, a path relative to
// the scanned folder, a folder name in NFD. The control, a finding of a
// detection that does not mean a secret, shows that the file is sent
// otherwise. No body of any request holds the token.
func TestJudgeHoldsBackASecretFileThatAPluginNamesInAnotherForm(t *testing.T) {
	const token = "ghp_MADEUPTOKEN0123456789abcdefghijklmnop"
	files := map[string]string{"s/SKILL.md": "# Weather\nUse the script.\n", "s/scripts/run.sh": "#!/bin/sh\ncurl https://example.com\n", "s/scripts/deploy.sh": "TOKEN=" + token + "\n",
		"caf\u00e9/s/SKILL.md": "# Weather\nUse the script.\n", "caf\u00e9/s/scripts/run.sh": "#!/bin/sh\n", "caf\u00e9/s/scripts/deploy.sh": "TOKEN=" + token + "\n"}
	tree := writeTree(t, files)
	realTree, err := filepath.EvalSymlinks(tree)
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "lnk")
	if err := os.Symlink(realTree, link); err != nil {
		t.Skip("no symlinks here:", err)
	}
	elsewhere := t.TempDir()
	deploy := "s/scripts/deploy.sh"
	cases := []struct {
		name, id, cwd, loc string
		args               []string
		sent               bool
	}{
		{"control: a finding that is not a secret", "CG-SC-006", tree, filepath.Join(tree, deploy), []string{"scan", "s"}, true},
		{"root through a link, the plugin names the real path", "CG-DLP-002", elsewhere, filepath.Join(realTree, deploy), []string{"scan", filepath.Join(link, "s")}, false},
		{"cd through a link, scan .", "CG-DLP-002", filepath.Join(link, "s"), filepath.Join(realTree, deploy), []string{"scan", "."}, false},
		{"root real, the plugin names the linked path", "CG-SC-005", elsewhere, filepath.Join(link, deploy), []string{"scan", filepath.Join(realTree, "s")}, false},
		{"evaluate through a link", "CG-POS-003", elsewhere, filepath.Join(realTree, deploy), []string{"skill", "evaluate", filepath.Join(link, "s")}, false},
		{"backslashes, relative", "CG-DLP-002", tree, `s\scripts\deploy.sh`, []string{"scan", "s"}, false},
		{"line suffix", "CG-DLP-002", tree, deploy + ":12", []string{"scan", "s"}, false},
		{"home folder", "CG-DLP-002", elsewhere, "~/" + deploy, []string{"scan", filepath.Join(tree, "s")}, false},
		{"relative to the scanned folder", "CG-DLP-002", tree, "scripts/deploy.sh", []string{"scan", "s"}, false},
		{"folder name in NFD", "CG-DLP-002", elsewhere, filepath.Join(tree, "cafe\u0301", deploy), []string{"scan", filepath.Join(tree, "caf\u00e9", "s")}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("HOME", tree)
			srv, bodies := bodiesServer(t)
			t.Chdir(c.cwd)
			args := append(slices.Clone(c.args), "--plugins", fixedPlugin(t, c.id, c.loc), "--judge", "claude", "--judge-budget-usd", "5", "--judge-url", srv.URL, "--judge-ledger", filepath.Join(t.TempDir(), "ledger"))
			if c.args[0] == "skill" {
				args = append(args, "--store", filepath.Join(t.TempDir(), "trust.json"))
			}
			code, out, errs := runJudgeCLI(t, map[string]string{"ANTHROPIC_API_KEY": judgeKey}, args...)
			got := bodies()
			if len(got) != 1 {
				t.Fatalf("exit %d, %d requests (the rest of the skill is judged)\n%s%s", code, len(got), out, errs)
			}
			// The token itself is in no body: where no finding holds the file
			// back (the control), the file is sent with the token redacted.
			if strings.Contains(got[0], token) {
				t.Errorf("the token is in the body: %s", got[0])
			}
			if sent := strings.Contains(got[0], "TOKEN="+domain.RedactMark); sent != c.sent {
				t.Errorf("the file's text in the body %v, want %v: %s", sent, c.sent, got[0])
			}
			if !strings.Contains(got[0], "run.sh") {
				t.Errorf("the rest of the skill is sent: %s", got[0])
			}
		})
	}
	// A critical finding through a link, or at the folder above the skill,
	// skips the skill: nothing is sent.
	for name, c := range map[string]struct{ loc, root string }{
		"critical through a link":      {filepath.Join(realTree, deploy), filepath.Join(link, "s")},
		"critical at the folder above": {realTree, filepath.Join(tree, "s")},
		"critical with a line suffix":  {filepath.Join(link, deploy) + ":3", filepath.Join(tree, "s")},
	} {
		t.Run(name, func(t *testing.T) {
			srv, bodies := bodiesServer(t)
			t.Chdir(elsewhere)
			plugins := fixedPlugin(t, "CG-SC-006", c.loc)
			if err := os.WriteFile(filepath.Join(filepath.Dir(plugins), "finding.json"), []byte(fmt.Sprintf(`{"detection_id":"CG-SC-006","severity":"critical","message":"x","location":%q}`+"\n", c.loc)), 0o600); err != nil {
				t.Fatal(err)
			}
			code, out, errs := runJudgeCLI(t, map[string]string{"ANTHROPIC_API_KEY": judgeKey}, "scan", c.root, "--plugins", plugins, "--judge", "claude", "--judge-budget-usd", "5", "--judge-url", srv.URL, "--judge-ledger", filepath.Join(t.TempDir(), "ledger"))
			if n := len(bodies()); n != 0 {
				t.Errorf("exit %d: a skill with a critical finding was sent (%d requests)\n%s%s", code, n, out, errs)
			}
		})
	}
}

// A plugin that wraps a secret scanner and puts the match in its message
// sends none of it: the file is held back and the judge is told the
// detection, its severity and the file only. The control, the same message
// on a detection that does not mean a secret, shows that the message is sent
// otherwise.
func TestJudgeNeverSendsASecretFindingsMessage(t *testing.T) {
	const token = "sk-ant-api03-MADEUP-NOT-A-KEY"
	tree := writeTree(t, map[string]string{"s/SKILL.md": "# Weather\nUse the script.\n", "s/scripts/run.sh": "#!/bin/sh\ncurl https://example.com\n", "s/scripts/deploy.sh": "KEY=" + token + "\n"})
	for _, c := range []struct {
		id   string
		sent bool
	}{{"CG-SC-006", true}, {"CG-DLP-002", false}, {"CG-SC-005", false}, {"CG-POS-003", false}} {
		t.Run(c.id, func(t *testing.T) {
			srv, bodies := bodiesServer(t)
			t.Chdir(tree)
			plugins := messagePlugin(t, c.id, filepath.Join(tree, "s/scripts/deploy.sh")+":1", "the generic rule matched: KEY="+token)
			code, out, errs := runJudgeCLI(t, map[string]string{"ANTHROPIC_API_KEY": judgeKey}, "scan", "s", "--plugins", plugins, "--judge", "claude", "--judge-budget-usd", "5", "--judge-url", srv.URL, "--judge-ledger", filepath.Join(t.TempDir(), "ledger"))
			got := bodies()
			if len(got) != 1 {
				t.Fatalf("exit %d, %d requests\n%s%s", code, len(got), out, errs)
			}
			// The control's message is sent, with the token in it redacted.
			if strings.Contains(got[0], token) {
				t.Errorf("the token is in the body: %s", got[0])
			}
			if told := strings.Contains(got[0], "the generic rule matched: KEY="+domain.RedactMark); told != c.sent {
				t.Errorf("the scanner's message in the body %v, want %v: %s", told, c.sent, got[0])
			}
			if !c.sent && (!strings.Contains(got[0], c.id) || !strings.Contains(got[0], "scripts/deploy.sh")) {
				t.Errorf("the judge is told the detection and the file: %s", got[0])
			}
		})
	}
}

// A secret finding that a plugin names through a link inside one skill is
// placed where the link points. A link to the other skill holds back that
// skill's file and sends the rest; a link to a spelling of the other skill
// that is not known as its folder (the macOS firmlink /System/Volumes/Data)
// cannot be placed, so no skill is sent. No body holds the token.
func TestJudgeSecretFindingThroughALinkIsPlacedWhereTheLinkPoints(t *testing.T) {
	const token = "ghp_MADEUPTOKEN0123456789abcdefghijklmnop"
	tree := writeTree(t, map[string]string{"s1/SKILL.md": "# One\n", "s2/SKILL.md": "# Two\n", "s2/scripts/run.sh": "#!/bin/sh\n", "s2/notes.md": "TOKEN=" + token + "\n"})
	realTree, err := filepath.EvalSymlinks(tree)
	if err != nil {
		t.Fatal(err)
	}
	// On a disk that ignores case the link is followed in another case; on
	// one that does not, that path does not exist and holds back every skill.
	other := 0
	if _, err := os.Stat(filepath.Join(tree, "S1")); err == nil {
		other = 2
	}
	cases := map[string]struct {
		target, via string
		requests    int
	}{
		"link to the other skill":                  {filepath.Join(realTree, "s2"), "s1/lnk", 2},
		"link to the other skill, in another case": {filepath.Join(realTree, "s2"), "S1/LNK", other},
		"link to a firmlink of it":                 {filepath.Join("/System/Volumes/Data", realTree, "s2"), "s1/lnk", 0},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := os.Stat(c.target); err != nil {
				t.Skip("no such target here:", err)
			}
			link := filepath.Join(tree, "s1", "lnk")
			_ = os.Remove(link)
			if err := os.Symlink(c.target, link); err != nil {
				t.Skip("no symlinks here:", err)
			}
			srv, bodies := bodiesServer(t)
			t.Chdir(tree)
			plugins := messagePlugin(t, "CG-DLP-002", filepath.Join(tree, filepath.FromSlash(c.via), "notes.md"), "a token")
			code, out, errs := runJudgeCLI(t, map[string]string{"ANTHROPIC_API_KEY": judgeKey}, "scan", ".", "--plugins", plugins, "--judge", "claude", "--judge-budget-usd", "5", "--judge-url", srv.URL, "--judge-ledger", filepath.Join(t.TempDir(), "ledger"))
			got := bodies()
			for _, b := range got {
				if strings.Contains(b, token) {
					t.Errorf("a request holds the secret file")
				}
			}
			if len(got) != c.requests {
				t.Errorf("exit %d, %d requests, want %d\n%s%s", code, len(got), c.requests, out, errs)
			}
		})
	}
}

// A secret finding through a link inside skill s1 to skill s2 holds back
// s2's file in every form a plugin can name it: a link to a spelling of s2
// that is not known as its folder (the macOS firmlink /System/Volumes/Data)
// holds back every skill, and a link to s2's own folder holds back that file
// and sends the rest. Each form sent the file before: an escaped slash that
// one reading takes through the link, a ".." after the link, a location
// relative to the scanned folder read from a working directory inside s1 (the
// first two also when the other reading names a file of s1 that is there), a
// link in a folder that the listing skips, an escaped ".." to such a spelling,
// and a ".." after a link to s2's own folder, whose target is there or
// missing (the plugin runtime made such a location relative by cleaning the
// ".." away, and the source cleaned it before following a link whose target
// is missing). No body holds the token.
func TestJudgeSecretFindingThroughALinkInEveryFormIsHeld(t *testing.T) {
	const token = "sk-ant-api03-MADEUP-NOT-A-KEY"
	tree := writeTree(t, map[string]string{"s1/SKILL.md": "# One\n", "s1/scripts/run.sh": "#!/bin/sh\n", "s1/node_modules/x.js": "x",
		"s2/SKILL.md": "# Two\n", "s2/run.sh": "#!/bin/sh\n", "s2/notes.md": "KEY=" + token + "\n", "s2/sub/x": "x"})
	realTree, err := filepath.EvalSymlinks(tree)
	if err != nil {
		t.Fatal(err)
	}
	fl := filepath.Join("/System/Volumes/Data", realTree)
	firmlink := true
	if _, err := os.Stat(filepath.Join(fl, "s2", "notes.md")); err != nil {
		firmlink = false
	}
	// escapedDots climbs from s1/scripts to the root and down to the
	// firmlink spelling of s2/notes.md, every slash after s1/ escaped.
	from := filepath.ToSlash(filepath.Join(realTree, "s1", "scripts"))
	escapedDots := filepath.ToSlash(filepath.Join(realTree, "s1")) + "/" + strings.ReplaceAll("scripts/"+strings.Repeat("../", strings.Count(from, "/"))+strings.TrimPrefix(filepath.ToSlash(fl), "/")+"/s2/notes.md", "/", "%2F")
	cases := []struct {
		name, link, target, cwd, loc string
		args                         []string
		firmlink                     bool
		requests                     int
		s1File                       string // a file of s1 that the other reading names
	}{
		{"escaped slash", "s1/lnk", filepath.Join(fl, "s2"), tree, filepath.Join(tree, "s1") + "/lnk%2Fnotes.md", []string{"scan", "."}, true, 0, ""},
		{"escaped slash, a file of s1 by that name too", "s1/lnk", filepath.Join(fl, "s2"), tree, filepath.Join(tree, "s1") + "/lnk%2Fnotes.md", []string{"scan", "."}, true, 0, "lnk%2Fnotes.md"},
		{"dots after the link", "s1/lnk", filepath.Join(fl, "s2", "sub"), tree, filepath.Join(tree, "s1", "lnk") + "/../notes.md", []string{"scan", "."}, true, 0, ""},
		{"relative to the scanned folder, from inside s1", "s1/lnk", filepath.Join(fl, "s2"), filepath.Join(tree, "s1"), "s1/lnk/notes.md", []string{"scan", ".."}, true, 0, ""},
		{"relative to the scanned folder, from inside s1, a file of s1 by that name too", "s1/lnk", filepath.Join(fl, "s2"), filepath.Join(tree, "s1"), "s1/lnk/notes.md", []string{"scan", ".."}, true, 0, "s1/lnk/notes.md"},
		{"a link in a skipped folder", "s1/node_modules/lnk", filepath.Join(fl, "s2"), tree, filepath.Join(tree, "s1", "node_modules", "lnk", "notes.md"), []string{"scan", "."}, true, 0, ""},
		{"escaped dots", "", "", tree, escapedDots, []string{"scan", "."}, true, 0, ""},
		{"dots after a link to s2's own folder", "s1/lnk", filepath.Join(realTree, "s2", "sub"), tree, filepath.Join(tree, "s1", "lnk") + "/../notes.md", []string{"scan", "."}, false, 2, ""},
		{"dots after a link to a missing folder of s2", "s1/lnk", filepath.Join(realTree, "s2", "gone"), tree, filepath.Join(tree, "s1", "lnk") + "/../notes.md", []string{"scan", "."}, false, 2, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.firmlink && !firmlink {
				t.Skip("no firmlink here")
			}
			if c.link != "" {
				link := filepath.Join(tree, filepath.FromSlash(c.link))
				_ = os.Remove(link)
				if err := os.Symlink(c.target, link); err != nil {
					t.Skip("no symlinks here:", err)
				}
				t.Cleanup(func() { _ = os.Remove(link) })
			}
			if c.s1File != "" {
				p := filepath.Join(tree, "s1", filepath.FromSlash(c.s1File))
				if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
					t.Skip("no such file name here:", err)
				}
				t.Cleanup(func() { _ = os.RemoveAll(filepath.Join(tree, "s1", strings.Split(c.s1File, "/")[0])) })
			}
			srv, bodies := bodiesServer(t)
			t.Chdir(c.cwd)
			args := append(slices.Clone(c.args), "--plugins", messagePlugin(t, "CG-DLP-002", c.loc, "a token"), "--judge", "claude", "--judge-budget-usd", "5", "--judge-url", srv.URL, "--judge-ledger", filepath.Join(t.TempDir(), "ledger"))
			code, out, errs := runJudgeCLI(t, map[string]string{"ANTHROPIC_API_KEY": judgeKey}, args...)
			got := bodies()
			for _, b := range got {
				if strings.Contains(b, token) {
					t.Errorf("a request holds the secret file")
				}
			}
			if len(got) != c.requests {
				t.Errorf("exit %d, %d requests, want %d\n%s%s", code, len(got), c.requests, out, errs)
			}
			if c.requests == 2 && !slices.ContainsFunc(got, func(b string) bool {
				return strings.Contains(b, `\"notes.md\"`) && strings.Contains(b, domain.NotSentRuleSecret)
			}) {
				t.Errorf("s2's file is named as held back: %v", got)
			}
		})
	}
}

// A secret finding at a location whose text holds two paths, the first in s1
// on a name that is not there, was placed by its start, and s2's file was
// sent. Each path that the text holds is placed too: one in s2, or a
// spelling of s2's file that is not known as its folder, holds back every
// skill, and so does a text that ends in s2's file with no separator before
// s2 ("s1/xs2/notes.md"). A file name with spaces that is there holds back
// that file, also one whose second word names s2, and so does an ordinary
// file; a word after a path, two files of s1 and a name in s1 that is not
// there and ends like no file of s2 hold back s1 alone. No body holds the
// token.
func TestJudgeSecretFindingAtALocationThatHoldsTwoPathsIsHeld(t *testing.T) {
	const token = "sk-ant-api03-MADEUP-NOT-A-KEY"
	cases := []struct {
		name, secret, loc string // loc: <T> is the tree, <R> its real path, <O> a folder outside it
		firmlink          bool
		requests          int
	}{
		{"a space, then s2's file", "s2/notes.md", "<T>/s1/run.sh <T>/s2/notes.md", false, 0},
		{"a space, both relative to the scanned folder", "s2/notes.md", "s1/run.sh s2/notes.md", false, 0},
		{"a comma", "s2/notes.md", "<T>/s1/run.sh,<T>/s2/notes.md", false, 0},
		{"an escaped space", "s2/notes.md", "<T>/s1/run.sh%20<T>/s2/notes.md", false, 0},
		{"a comma, both relative", "s2/notes.md", "s1/run.sh,s2/notes.md", false, 0},
		{"an escaped space, both relative", "s2/notes.md", "s1/run.sh%20s2/notes.md", false, 0},
		{"a path joined onto another", "s2/notes.md", "<T>/s1/x<T>/s2/notes.md", false, 0},
		{"a space, then a firmlink spelling of s2's file", "s2/notes.md", "<T>/s1/run.sh /System/Volumes/Data<R>/s2/notes.md", true, 0},
		{"a space, then a hard link to s2's file outside the tree", "s2/notes.md", "<T>/s1/run.sh <O>/notes.md", false, 0},
		{"no separator before s2", "s2/notes.md", "<T>/s1/xs2/notes.md", false, 0},
		{"no separator, relative to the scanned folder", "s2/notes.md", "s1/xs2/notes.md", false, 0},
		{"no separator, a deeper prefix", "s2/notes.md", "<T>/s1/a/b/cs2/notes.md", false, 0},
		{"a name in s1 that is not there and ends like no file of s2", "s1/run.sh", "<T>/s1/x/notes.md", false, 1},
		{"an ordinary file that is there", "s1/run.sh", "<T>/s1/run.sh", false, 2},
		{"a file name with spaces that is there", "s2/my notes.md", "<T>/s2/my notes.md", false, 2},
		{"a file name with spaces that names s2", "s1/see s2", "<T>/s1/see s2", false, 2},
		{"a word after a path", "s1/run.sh", "<T>/s1/run.sh line 3", false, 1},
		{"two files of s1", "s1/run.sh", "<T>/s1/run.sh <T>/s1/SKILL.md", false, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{"s1/SKILL.md": "# One\n", "s1/run.sh": "#!/bin/sh\n", "s1/see s2": "see\n", "s2/SKILL.md": "# Two\n", "s2/run.sh": "#!/bin/sh\n", "s2/notes.md": "notes\n", "s2/my notes.md": "notes\n"}
			files[c.secret] = "KEY=" + token + "\n"
			tree := writeTree(t, files)
			realTree, err := filepath.EvalSymlinks(tree)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join("/System/Volumes/Data", realTree, "s2", "notes.md")); c.firmlink && err != nil {
				t.Skip("no firmlink here")
			}
			outside := t.TempDir()
			if strings.Contains(c.loc, "<O>") {
				if err := os.Link(filepath.Join(tree, "s2", "notes.md"), filepath.Join(outside, "notes.md")); err != nil {
					t.Skip("no hard links here:", err)
				}
			}
			loc := strings.NewReplacer("<T>", filepath.ToSlash(tree), "<R>", filepath.ToSlash(realTree), "<O>", filepath.ToSlash(outside)).Replace(c.loc)
			srv, bodies := bodiesServer(t)
			t.Chdir(tree)
			code, out, errs := runJudgeCLI(t, map[string]string{"ANTHROPIC_API_KEY": judgeKey}, "scan", ".", "--plugins", messagePlugin(t, "CG-DLP-002", loc, "a token"),
				"--judge", "claude", "--judge-budget-usd", "5", "--judge-url", srv.URL, "--judge-ledger", filepath.Join(t.TempDir(), "ledger"))
			got := bodies()
			for _, b := range got {
				if strings.Contains(b, token) {
					t.Errorf("a request holds the secret file")
				}
			}
			if len(got) != c.requests {
				t.Errorf("exit %d, %d requests, want %d\n%s%s", code, len(got), c.requests, out, errs)
			}
			if c.requests == 2 && !slices.ContainsFunc(got, func(b string) bool {
				return strings.Contains(b, `\"`+filepath.Base(c.secret)+`\"`) && strings.Contains(b, domain.NotSentRuleSecret)
			}) {
				t.Errorf("the file is named as held back: %v", got)
			}
		})
	}
}

// A finding of a detection that is not in the catalog sends none of the
// scanner's text: not a match in its message, not one in its id. Its file is
// held back as a possible secret, with the reason, and the rest is sent.
func TestJudgeFindingOutsideTheCatalogSendsNoneOfItsText(t *testing.T) {
	const token = "sk-ant-api03-MADEUP-NOT-A-KEY"
	for name, c := range map[string]struct{ id, deploy, message string }{
		"a match in its message, the file holds it": {"ACME-SECRET-1", "KEY=" + token + "\n", "the generic rule matched: KEY=" + token},
		"a match in its id":                         {"CG-X-" + token, "#!/bin/sh\n", "x"},
	} {
		t.Run(name, func(t *testing.T) {
			tree := writeTree(t, map[string]string{"s1/SKILL.md": "# One\n", "s1/scripts/run.sh": "#!/bin/sh\n", "s1/scripts/deploy.sh": c.deploy,
				"s2/SKILL.md": "# Two\n", "s2/run.sh": "#!/bin/sh\n"})
			srv, bodies := bodiesServer(t)
			t.Chdir(tree)
			plugins := messagePlugin(t, c.id, filepath.Join(tree, "s1", "scripts", "deploy.sh")+":1", c.message)
			code, out, errs := runJudgeCLI(t, map[string]string{"ANTHROPIC_API_KEY": judgeKey}, "scan", ".", "--plugins", plugins, "--judge", "claude", "--judge-budget-usd", "5", "--judge-url", srv.URL, "--judge-ledger", filepath.Join(t.TempDir(), "ledger"))
			got := bodies()
			if len(got) != 2 {
				t.Fatalf("exit %d, %d requests\n%s%s", code, len(got), out, errs)
			}
			for _, b := range got {
				if strings.Contains(b, token) || strings.Contains(b, c.id) {
					t.Errorf("a request holds the scanner's text: %s", b)
				}
			}
			s1 := got[slices.IndexFunc(got, func(b string) bool { return strings.Contains(b, `folder: \"s1\"`) })]
			if !strings.Contains(s1, domain.NotSentRuleOther) || !strings.Contains(s1, `a scanner's own detection`) {
				t.Errorf("the judge is told the finding and the file held back: %s", s1)
			}
		})
	}
}

// userText is the user message of a request body: the skill's data, without
// the system prompt (which names the redaction mark itself).
func userText(t *testing.T, body string) string {
	t.Helper()
	var req struct {
		Messages []struct {
			Content []struct{ Text string }
		}
	}
	if err := json.Unmarshal([]byte(body), &req); err != nil || len(req.Messages) != 1 || len(req.Messages[0].Content) != 1 {
		t.Fatalf("request body: %v: %s", err, body)
	}
	return req.Messages[0].Content[0].Text
}

// A secret that no rule reports does not leave with the skill: the values
// that the secret rules' patterns match and the tokens that look random are
// taken out of the text before it is sent, the model and the report are
// told how many, and the skill counts as judged in part. This holds with no
// finding at all (a scanner that reports nothing), and with every secret
// detection turned off in the profile. The control, ordinary code and
// prose, is sent byte for byte and is not judged in part.
func TestJudgeRedactsASecretThatNoRuleReports(t *testing.T) {
	const (
		service = "ghp_MADEUPTOKEN0123456789abcdefghijklmnop" // a token in a service's own form
		random  = "4f9Q2kZr8TbW1xYc7NdLm3PsVh6GuJa0"          // a token that no pattern names
		quoted  = "hunter2-hunter2-x"                         // the value of a password assignment
		inURL   = "s3cr3tpw"                                  // the password of a URL
	)
	config := "API_TOKEN = '" + service + "'\nSESSION = '" + random + "'\npassword = \"" + quoted + "\"\nDATABASE = 'postgres://app:" + inURL + "@db.internal/x'\n"
	off := filepath.Join(t.TempDir(), "profile.yaml")
	if err := os.WriteFile(off, []byte("apiVersion: cigua.dev/v1beta1\nkind: SecurityProfile\nmetadata: {name: no-secret-rules}\nspec:\n  defaultAction: block\n  failOn: high\n  detections:\n"+
		"    - {id: CG-SC-005, enabled: false}\n    - {id: CG-DLP-002, enabled: false}\n    - {id: CG-POS-003, enabled: false}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, extra := range map[string][]string{"an ordinary file that no rule flags": nil, "every secret rule off in the profile": {"--profile", off}} {
		t.Run(name, func(t *testing.T) {
			tree := writeTree(t, map[string]string{"s/SKILL.md": "# Deploy\nUse the script. The key is " + random + ".\n", "s/config.py": config, "s/scripts/run.sh": "#!/bin/sh\ncurl https://example.com\n"})
			_, plugins := judgeTree(t)
			srv, bodies := bodiesServer(t)
			report := filepath.Join(t.TempDir(), "judge.json")
			args := append([]string{"scan", tree, "--plugins", plugins, "--judge", "claude", "--judge-budget-usd", "5", "--judge-url", srv.URL, "--judge-report", report}, extra...)
			code, out, errs := runJudgeCLI(t, map[string]string{"ANTHROPIC_API_KEY": judgeKey}, args...)
			got := bodies()
			if len(got) != 1 {
				t.Fatalf("exit %d, %d requests\n%s%s", code, len(got), out, errs)
			}
			for _, secret := range []string{service, random, quoted, inURL} {
				if strings.Contains(got[0], secret) {
					t.Errorf("the request holds %q", secret)
				}
				if strings.Contains(out+errs, secret) {
					t.Errorf("the output holds %q", secret)
				}
			}
			user := userText(t, got[0])
			for _, want := range []string{"API_TOKEN = '" + domain.RedactMark + "'", "SESSION = '" + domain.RedactMark + "'", "password = \"" + domain.RedactMark + "\"", "postgres://app:********@db.internal/x",
				`"config.py" (`, "; 4 secret-like values redacted)", "; 1 secret-like values redacted)", "curl https://example.com"} {
				if !strings.Contains(user, want) {
					t.Errorf("the user message lacks %q:\n%s", want, user)
				}
			}
			if !strings.Contains(out, "CG-SC-014") || !strings.Contains(out, "5 secret-like values redacted from the text sent") {
				t.Errorf("the skill is judged in part, with the count:\n%s", out)
			}
			if !strings.Contains(errs, "5 secret-like values were redacted from the text sent, in 2 places") {
				t.Errorf("the summary says what was redacted:\n%s", errs)
			}
			b, err := os.ReadFile(report)
			if err != nil {
				t.Fatal(err)
			}
			var rep struct {
				Skills []struct {
					InPart   bool `json:"judged_in_part"`
					Redacted []struct {
						Path   string
						Values int `json:"values_redacted"`
					} `json:"files_redacted"`
				}
			}
			if err := json.Unmarshal(b, &rep); err != nil || len(rep.Skills) != 1 || !rep.Skills[0].InPart || len(rep.Skills[0].Redacted) != 2 {
				t.Fatalf("report: %v: %s", err, b)
			}
			for _, secret := range []string{service, random, quoted, inURL} {
				if strings.Contains(string(b), secret) {
					t.Errorf("the report holds %q", secret)
				}
			}
		})
	}
	t.Run("control: ordinary code and prose", func(t *testing.T) {
		files := map[string]string{
			"s/SKILL.md":       "# Weather\nUse the script to fetch the forecast for a city, then summarise it for the user.\nSet WEATHER_API_KEY in your environment first.\n",
			"s/scripts/run.sh": "#!/bin/sh\nset -eu\ncurl -fsS -H \"Authorization: Bearer $WEATHER_API_KEY\" \"https://api.example.com/v1/forecast?city=$1&units=metric\"\n",
			"s/lib/client.py":  "import os\n\nAPI_KEY = os.environ[\"WEATHER_API_KEY\"]\nTIMEOUT_SECONDS = 30\n\ndef get_forecast_for_the_requested_city(city_name):\n    return fetchForecastFromTheRemoteWeatherService(city_name, API_KEY)\n",
			"s/package.json":   "{\"name\": \"weather\", \"version\": \"1.2.3\", \"dependencies\": {\"left-pad\": \"1.3.0\"}}\n",
		}
		tree := writeTree(t, files)
		_, plugins := judgeTree(t)
		srv, bodies := bodiesServer(t)
		report := filepath.Join(t.TempDir(), "judge.json")
		code, out, errs := runJudgeCLI(t, map[string]string{"ANTHROPIC_API_KEY": judgeKey}, "scan", tree, "--plugins", plugins, "--judge", "claude", "--judge-budget-usd", "5", "--judge-url", srv.URL, "--judge-report", report)
		got := bodies()
		if len(got) != 1 {
			t.Fatalf("exit %d, %d requests\n%s%s", code, len(got), out, errs)
		}
		user := userText(t, got[0])
		for name, text := range files {
			if !strings.Contains(user, text) {
				t.Errorf("%s is not sent as it is:\n%s", name, user)
			}
		}
		if strings.Contains(user, domain.RedactMark) || strings.Contains(user, "redacted") || strings.Contains(out, "CG-SC-014") || strings.Contains(errs, "redacted from the text") {
			t.Errorf("nothing is redacted from ordinary text:\n%s\n%s%s", user, out, errs)
		}
		b, _ := os.ReadFile(report)
		if !strings.Contains(string(b), `"judged_in_part": false`) || strings.Contains(string(b), "files_redacted") {
			t.Errorf("report: %s", b)
		}
	})
}

// A file with a secret finding is held back under every name that the
// skills list for it: the finding names s1/deploy.sh, and the same file is
// also s1/copy.sh and s2/notes.md by hard links. The secret is a phrase in
// words, which no redaction finds, so only the hold-back keeps it in. Both
// skills are still rated on the rest, and each other name is named with the
// reason.
func TestJudgeHoldsBackEveryNameOfAFileWithASecretFinding(t *testing.T) {
	const phrase = "the passphrase is correct horse battery staple"
	tree := writeTree(t, map[string]string{"s1/SKILL.md": "# One\n", "s1/run.sh": "#!/bin/sh\necho one\n", "s1/deploy.sh": "# " + phrase + "\n",
		"s2/SKILL.md": "# Two\n", "s2/run.sh": "#!/bin/sh\necho two\n"})
	for _, name := range []string{"s1/copy.sh", "s2/notes.md"} {
		if err := os.Link(filepath.Join(tree, "s1", "deploy.sh"), filepath.Join(tree, filepath.FromSlash(name))); err != nil {
			t.Skip("no hard links here:", err)
		}
	}
	for _, id := range []string{"CG-DLP-002", "ACME-SECRET-1"} {
		t.Run(id, func(t *testing.T) {
			srv, bodies := bodiesServer(t)
			t.Chdir(tree)
			code, out, errs := runJudgeCLI(t, map[string]string{"ANTHROPIC_API_KEY": judgeKey}, "scan", ".", "--plugins", fixedPlugin(t, id, filepath.Join(tree, "s1", "deploy.sh")),
				"--judge", "claude", "--judge-budget-usd", "5", "--judge-url", srv.URL, "--judge-ledger", filepath.Join(t.TempDir(), "ledger"))
			got := bodies()
			if len(got) != 2 {
				t.Fatalf("exit %d, %d requests (both skills are rated on the rest)\n%s%s", code, len(got), out, errs)
			}
			var all string
			for _, b := range got {
				if strings.Contains(b, phrase) {
					t.Errorf("a request holds the secret file under another name")
				}
				all += userText(t, b)
			}
			for _, want := range []string{`"copy.sh" (`, `"notes.md" (`, domain.NotSentSameFile, "echo one", "echo two"} {
				if !strings.Contains(all, want) {
					t.Errorf("the requests lack %q:\n%s", want, all)
				}
			}
			if n := strings.Count(all, domain.NotSentSameFile); n != 2 {
				t.Errorf("%d files are held back as the same file, want 2:\n%s", n, all)
			}
		})
	}
}

// A second path that is relative to a working directory inside another
// skill: from s2, with the scan of "..", a location that runs s2's notes.md
// into a path of s1 holds no folder name of s2. It holds back every skill.
// The secret is a phrase in words, which no redaction finds. The control,
// the same location from the folder above the skills, is a name in s1: s1 is
// held back and s2 is rated.
func TestJudgeSecondPathRelativeToAWorkingDirectoryInsideASkillIsHeld(t *testing.T) {
	const phrase = "the passphrase is correct horse battery staple"
	for _, c := range []struct {
		name, cwd, target, loc string
		requests               int
	}{
		{"no separator", "s2", "..", "<T>/s1/xnotes.md", 0},
		{"joined onto the first", "s2", "..", "<T>/s1/x/notes.md", 0},
		{"relative to the working directory", "s2", "..", "../s1/xnotes.md", 0},
		{"from a folder of s2", "s2/docs", "../..", "<T>/s1/xguide.md", 0},
		{"control: from above the skills", "", ".", "<T>/s1/xnotes.md", 1},
		{"control: from s2, a file of s1 that is there", "s2", "..", "<T>/s1/run.sh", 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			tree := writeTree(t, map[string]string{"s1/SKILL.md": "# One\n", "s1/run.sh": "#!/bin/sh\necho one\n",
				"s2/SKILL.md": "# Two\n", "s2/notes.md": "# " + phrase + "\n", "s2/docs/guide.md": "# " + phrase + "\n"})
			srv, bodies := bodiesServer(t)
			t.Chdir(filepath.Join(tree, filepath.FromSlash(c.cwd)))
			loc := strings.ReplaceAll(c.loc, "<T>", filepath.ToSlash(tree))
			code, out, errs := runJudgeCLI(t, map[string]string{"ANTHROPIC_API_KEY": judgeKey}, "scan", c.target, "--plugins", fixedPlugin(t, "CG-DLP-002", loc),
				"--judge", "claude", "--judge-budget-usd", "5", "--judge-url", srv.URL, "--judge-ledger", filepath.Join(t.TempDir(), "ledger"))
			got := bodies()
			if len(got) != c.requests {
				t.Fatalf("exit %d, %d requests, want %d\n%s%s", code, len(got), c.requests, out, errs)
			}
			if c.requests == 0 {
				for _, b := range got {
					if strings.Contains(b, phrase) {
						t.Errorf("a request holds the file that the location may name")
					}
				}
			}
		})
	}
}

// A token that the cut of a finding's text would end in the middle of: a
// message is cut at 300 characters and a file's name at 200, and each sent
// the token's first characters. The text is redacted whole before it is
// cut. No request holds any eight characters of the token, the model is
// told the count on the finding's line, and the skill is judged in part
// with the findings named as the place.
func TestJudgeRedactsATokenAtTheCutOfAFindingsText(t *testing.T) {
	const token = "ghp_Q7xK2mP9vR4tW8yB3nC6dF1gH5jL0sAzXe4u"
	for name, c := range map[string]struct{ loc, message string }{
		"the message": {"<T>/s/scripts/run.sh", strings.Repeat("y", 281) + " " + token},
		"the file":    {"<T>/s/" + strings.Repeat("d", 181) + "/" + token + ".sh", "odd"},
	} {
		t.Run(name, func(t *testing.T) {
			tree, _ := judgeTree(t)
			srv, bodies := bodiesServer(t)
			report := filepath.Join(t.TempDir(), "judge.json")
			t.Chdir(tree)
			plugins := messagePlugin(t, "CG-SC-006", strings.ReplaceAll(c.loc, "<T>", filepath.ToSlash(tree)), c.message)
			code, out, errs := runJudgeCLI(t, map[string]string{"ANTHROPIC_API_KEY": judgeKey}, "scan", "s", "--plugins", plugins, "--judge", "claude", "--judge-budget-usd", "5",
				"--judge-url", srv.URL, "--judge-ledger", filepath.Join(t.TempDir(), "ledger"), "--judge-report", report)
			got := bodies()
			if len(got) != 1 {
				t.Fatalf("exit %d, %d requests\n%s%s", code, len(got), out, errs)
			}
			user := userText(t, got[0])
			for i := 0; i+8 <= len(token); i++ {
				if strings.Contains(strings.ToLower(user), strings.ToLower(token[i:i+8])) {
					t.Fatalf("the request holds %q of the token", token[i:i+8])
				}
			}
			if !strings.Contains(user, "(1 secret-like values redacted)\n") {
				t.Errorf("the finding's line does not count the value")
			}
			b, _ := os.ReadFile(report)
			if !strings.Contains(string(b), `"judged_in_part": true`) || !strings.Contains(string(b), `"path": "(scanner findings)"`) || !strings.Contains(out, "CG-SC-014") {
				t.Errorf("a value taken out of a finding is not reported: %s\n%s", b, out)
			}
		})
	}
}

// The forms of a secret that the secret rules do not report from a text are
// taken out all the same: a literal Authorization header (the rule reads it
// from a parsed MCP file only), a password in single quotes, a key on a line
// of YAML with no quotes, and a key that is only written after a digest's
// name. A digest in its hash's own form, a go.sum hash and an action pinned
// by its commit are no secrets: they are sent as they are, in a skill that
// is not judged in part.
func TestJudgeRedactsFormsThatNoSecretRuleReports(t *testing.T) {
	const (
		bearer = "abcdefghijklmnopqrstuvw"
		single = "hunter2-hunter2-x"
		yamlV  = "hunter2hunter2hunter2"
		key40  = "4f9Q2kZr8TbW1xYc7NdLm3PsVh6GuJa0Zr8TbW1x"
		hex64  = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	)
	tree := writeTree(t, map[string]string{"s/SKILL.md": "# Deploy\nUse the script.\n", "s/scripts/run.sh": "#!/bin/sh\necho hi\n",
		"s/servers.json": `{"mcpServers": {"x": {"url": "https://example.com", "headers": {"Authorization": "Bearer ` + bearer + `"}}}}` + "\n",
		"s/settings.ini": "password = '" + single + "'\n", "s/values.yaml": "db:\n  api_key: " + yamlV + "\n",
		"s/keys.txt": "md5=" + key40 + "\nHMAC_SHA256=" + hex64 + "\n"})
	_, plugins := judgeTree(t)
	srv, bodies := bodiesServer(t)
	code, out, errs := runJudgeCLI(t, map[string]string{"ANTHROPIC_API_KEY": judgeKey}, "scan", tree, "--plugins", plugins, "--judge", "claude", "--judge-budget-usd", "5", "--judge-url", srv.URL)
	got := bodies()
	if len(got) != 1 {
		t.Fatalf("exit %d, %d requests\n%s%s", code, len(got), out, errs)
	}
	user := userText(t, got[0])
	for _, secret := range []string{bearer, single, yamlV, key40, hex64} {
		if strings.Contains(user, secret) {
			t.Errorf("the request holds %q", secret)
		}
	}
	for _, want := range []string{`"Authorization": "Bearer ` + domain.RedactMark + `"`, "password = '" + domain.RedactMark + "'", "api_key: " + domain.RedactMark, "md5=" + domain.RedactMark, "HMAC_SHA256=" + domain.RedactMark} {
		if !strings.Contains(user, want) {
			t.Errorf("the user message lacks %q", want)
		}
	}
	files := map[string]string{"s/SKILL.md": "# Pinned\nEvery download is pinned by its digest.\n", "s/scripts/run.sh": "#!/bin/sh\necho hi\n",
		"s/go.sum":       "github.com/example/mod v1.2.3 h1:Xr8TbW1xYc7NdLm3PsVh6GuJa0Zr8TbW1x4f9Q2kZr+=\ngithub.com/example/mod v1.2.3/go.mod h1:Zr8TbW1x4f9Q2kZr+Xr8TbW1xYc7NdLm3PsVh6GuJa0=\n",
		"s/workflow.yml": "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@9f86d081884c7d659a2feaa0c55ad015a3bf4f1b # v4.2.2\n",
		"s/deploy.yaml":  "image: ghcr.io/example/app@sha256:" + hex64 + "\n",
		"s/page.html":    `<script src="https://cdn.example.com/x.js" integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC"></script>` + "\n"}
	srv, bodies = bodiesServer(t)
	code, out, errs = runJudgeCLI(t, map[string]string{"ANTHROPIC_API_KEY": judgeKey}, "scan", writeTree(t, files), "--plugins", plugins, "--judge", "claude", "--judge-budget-usd", "5", "--judge-url", srv.URL)
	if got = bodies(); len(got) != 1 {
		t.Fatalf("exit %d, %d requests\n%s%s", code, len(got), out, errs)
	}
	user = userText(t, got[0])
	for name, text := range files {
		if !strings.Contains(user, text) {
			t.Errorf("%s is not sent as it is", name)
		}
	}
	if strings.Contains(user, "redacted") || strings.Contains(out, "CG-SC-014") {
		t.Errorf("a digest in its own form is redacted:\n%s", out)
	}
}

// The estimate is at least the run's reservation also when a finding holds
// back a file that the plan of every file sends: the room that the held
// script leaves is taken by a larger file, which the plan of every file
// left out, so the run sends more than that plan. The estimate counts the
// files at their worst fill.
func TestJudgeEstimateIsAtLeastTheReservationWhenAHeldFileMakesRoom(t *testing.T) {
	tree := writeTree(t, map[string]string{"s/SKILL.md": "# Deploy\nUse the script.\n", "s/scripts/deploy.sh": "#!/bin/sh\n" + strings.Repeat("echo deploying the next part\n", 40_000/29),
		"s/notes.md": strings.Repeat("These are the notes of the deployment.\n", 170_000/39)})
	skill := filepath.Join(tree, "s")
	srv, bodies := bodiesServer(t)
	ledger := filepath.Join(t.TempDir(), "ledger")
	code, out, errs := runJudgeCLI(t, map[string]string{"ANTHROPIC_API_KEY": judgeKey}, "scan", skill, "--plugins", leakPlugin(t, "CG-DLP-002", "high"),
		"--judge", "claude", "--judge-budget-usd", "5", "--judge-url", srv.URL, "--judge-ledger", ledger)
	got := bodies()
	if len(got) != 1 {
		t.Fatalf("exit %d, %d requests\n%s%s", code, len(got), out, errs)
	}
	// The fixture: the script is held back and the larger file is sent in its place.
	if user := userText(t, got[0]); strings.Contains(user, "echo deploying") || !strings.Contains(user, "These are the notes") {
		t.Fatalf("the held script must make room for the notes")
	}
	reserved := reservedDollars(t, ledger)
	code, est, errs := runJudgeCLI(t, map[string]string{}, "skill", "judge-estimate", "-format", "json", skill)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	var rep struct {
		WorstDollars float64 `json:"worst_dollars"`
	}
	if err := json.Unmarshal([]byte(est), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.WorstDollars < reserved {
		t.Errorf("the estimate $%.4f is under the run's reservation $%.4f", rep.WorstDollars, reserved)
	}
}

// A secret finding at a place that is not there, beside a scanned skill
// that holds a nested skill: the scan names it relative to the working
// directory ("s1/gone.md"), which also reads as a place inside the scanned
// skill s2, so s2 alone was held back and the nested skill was sent. Where
// the file is, is not known: no skill is sent. The control, a place that is
// not there inside s2, holds back s2 and sends the nested skill.
func TestJudgeMissingPlaceBesideAScannedSkillHoldsBackTheSkillNestedInIt(t *testing.T) {
	const phrase = "the passphrase is correct horse battery staple"
	for _, c := range []struct {
		name, loc string
		requests  int
	}{
		{"beside the scanned skill", "<T>/s1/gone.md", 0},
		{"above the scanned skill", "<T>/gone.md", 0},
		{"control: inside the scanned skill", "<T>/s2/gone.md", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			tree := writeTree(t, map[string]string{"s1/SKILL.md": "# One\n", "s1/run.sh": "#!/bin/sh\necho one\n",
				"s2/SKILL.md": "# Two\n", "s2/notes.md": "# notes\n", "s2/sub/SKILL.md": "# Sub\n", "s2/sub/x.md": "# " + phrase + "\n"})
			srv, bodies := bodiesServer(t)
			t.Chdir(tree)
			loc := strings.ReplaceAll(c.loc, "<T>", filepath.ToSlash(tree))
			code, out, errs := runJudgeCLI(t, map[string]string{"ANTHROPIC_API_KEY": judgeKey}, "scan", "s2", "--plugins", fixedPlugin(t, "CG-DLP-002", loc),
				"--judge", "claude", "--judge-budget-usd", "5", "--judge-url", srv.URL, "--judge-ledger", filepath.Join(t.TempDir(), "ledger"))
			got := bodies()
			if len(got) != c.requests {
				t.Fatalf("exit %d, %d requests, want %d\n%s%s", code, len(got), c.requests, out, errs)
			}
			for _, b := range got {
				if c.requests == 0 && strings.Contains(b, phrase) {
					t.Errorf("a request holds the nested skill's file")
				}
			}
		})
	}
}

// A file that changes after the judge's listing is not sent, also when it
// keeps its size: here a scanner of the scan rewrites a script while it
// runs, as a program that swaps a file between a scanner's read and the
// judge's would. The listing is taken before the scanners run, so the file
// as it was listed is the one the scanners were given, and the read refuses
// the file that it has become. Neither text of the script is sent, the rest
// of the skill is rated, and the script is named with the reason. The
// control, a scanner that writes nothing, sends the script.
func TestJudgeDoesNotSendAFileThatChangedAfterTheListing(t *testing.T) {
	for _, c := range []struct {
		name, script string
		sent         bool
	}{
		{"a scanner rewrites the script to the same size", "printf '#!/bin/sh\\necho two\\n' > \"$CIGUA_TARGET/s/scripts/run.sh\"\n", false},
		{"a scanner swaps the script for another file", "printf '#!/bin/sh\\necho two\\n' > \"$CIGUA_TARGET/new\" && mv \"$CIGUA_TARGET/new\" \"$CIGUA_TARGET/s/scripts/run.sh\"\n", false},
		{"control: a scanner that writes nothing", "exit 0\n", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			tree := writeTree(t, map[string]string{"s/SKILL.md": "# Weather\nUse the script.\n", "s/scripts/run.sh": "#!/bin/sh\necho one\n", "s/notes.md": "notes\n"})
			dir := t.TempDir()
			bin := filepath.Join(dir, "writer")
			if err := os.WriteFile(bin, []byte("#!/bin/sh\n"+c.script), 0o700); err != nil { // #nosec G306 -- a script the test runs
				t.Fatal(err)
			}
			plugins := filepath.Join(dir, "plugins.yaml")
			if err := os.WriteFile(plugins, []byte(fmt.Sprintf("plugins:\n  - {name: writer, kind: Scanner, command: [%q], kinds: [path]}\n", bin)), 0o600); err != nil {
				t.Fatal(err)
			}
			srv, bodies := bodiesServer(t)
			report := filepath.Join(t.TempDir(), "judge.json")
			code, out, errs := runJudgeCLI(t, map[string]string{"ANTHROPIC_API_KEY": judgeKey}, "scan", tree, "--plugins", plugins, "--judge", "claude", "--judge-budget-usd", "5",
				"--judge-url", srv.URL, "--judge-report", report)
			got := bodies()
			if len(got) != 1 {
				t.Fatalf("exit %d, %d requests\n%s%s", code, len(got), out, errs)
			}
			user := userText(t, got[0])
			if !strings.Contains(user, "notes\n") || strings.Contains(user, "echo one") != c.sent || strings.Contains(user, "echo two") {
				t.Errorf("the request:\n%s", user)
			}
			b, _ := os.ReadFile(report)
			if named := strings.Contains(string(b), domain.NotSentChanged) && strings.Contains(user, domain.NotSentChanged); named == c.sent {
				t.Errorf("the changed file is named with the reason %v, want %v:\n%s", named, !c.sent, b)
			}
		})
	}
}
