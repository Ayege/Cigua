package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/skilljudge"
	"github.com/ayege/cigua/adapters/outbound/skillsource"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/plugins/agent-config-scanner/rules"
)

// judgeFlags are the flags of the LLM pass of the skill check (ADR-0077). The
// pass is off unless --judge is given: it sends the skill's text to a third
// party, so no environment variable alone turns it on.
type judgeFlags struct {
	mode, model, effort, ledger, prices, url, report string
	budget                                           float64
	maxInput, maxTokens, workers                     int
}

func (j *judgeFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&j.mode, "judge", "", "rate each skill with a Claude model after the rules (`claude`); sends the skill's text files to the Anthropic API, so it is off unless you ask; needs --judge-budget-usd and ANTHROPIC_API_KEY or ANTHROPIC_AUTH_TOKEN")
	fs.Float64Var(&j.budget, "judge-budget-usd", 0, "spending cap `USD` for the judge (required with --judge): a request whose worst case could pass it is not sent, and a reply that costs more than its reservation stops the judge; the total can pass the cap only by the cost beyond their reservations of the requests already in flight")
	fs.StringVar(&j.model, "judge-model", skilljudge.DefaultModel, "judge model `ID` (a model other than the default needs --judge-prices)")
	fs.StringVar(&j.effort, "judge-effort", skilljudge.DefaultEffort, "judge effort `LEVEL`: low, medium, high, xhigh or max")
	fs.IntVar(&j.maxInput, "judge-max-input-tokens", app.DefaultJudgeInputTokens, "size limit `N` of one skill's request in estimated input tokens; files that do not fit are named to the judge and the skill counts as judged in part")
	fs.IntVar(&j.maxTokens, "judge-max-tokens", skilljudge.DefaultMaxTokens, "max_tokens `N` of a reply (thinking and the answer)")
	fs.IntVar(&j.workers, "judge-workers", app.DefaultJudgeWorkers, "skills rated at once `N`")
	fs.StringVar(&j.ledger, "judge-ledger", "", "spending ledger `FILE`, shared by every scan that names it so that they stay under one cap (default: this scan alone)")
	fs.StringVar(&j.prices, "judge-prices", "", "price table `FILE` (JSON: model, source, date, dollars per million tokens) in place of the built-in Haiku 5.5 list prices")
	fs.StringVar(&j.url, "judge-url", "", "API base `URL` (default https://api.anthropic.com; https only, except a host on this machine)")
	fs.StringVar(&j.report, "judge-report", "", "write what the judge did for each skill, with the ledger, as JSON to `FILE`")
}

// judgeSession is a judge that is on for one command.
type judgeSession struct {
	judge *skilljudge.Judge
	flags *judgeFlags
}

// start checks the flags and the credentials, and attaches the judge to the
// scan engine. It returns nil when the judge is off. Every judge flag without
// --judge is an error, so that a gate does not run unjudged by a mistake.
func (j *judgeFlags) start(env *cli.Env, fs *flag.FlagSet, uc *app.ScanArtifact) (*judgeSession, error) {
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if j.mode == "" {
		if names := judgeFlagsSet(set); len(names) > 0 {
			return nil, fmt.Errorf("%s needs --judge claude", strings.Join(names, ", "))
		}
		return nil, nil
	}
	if j.mode != "claude" {
		return nil, fmt.Errorf("--judge %q: the only judge is claude", j.mode)
	}
	if !set["judge-budget-usd"] || j.budget <= 0 {
		return nil, errors.New("--judge needs --judge-budget-usd with an amount above 0: the judge spends money, and it does not run without a cap")
	}
	prices := skilljudge.DefaultPrices()
	if j.prices != "" {
		var err error
		if prices, err = skilljudge.LoadPrices(j.prices); err != nil {
			return nil, err
		}
	}
	ledger, err := skilljudge.NewLedger(j.budget, j.ledger)
	if err != nil {
		return nil, err
	}
	// The credential is read here, once, and handed to the adapter: nothing
	// prints, logs or stores it. The key wins over a token, as the SDKs do.
	judge, err := skilljudge.New(skilljudge.Config{BaseURL: j.url, Model: j.model, Effort: j.effort, MaxTokens: j.maxTokens,
		APIKey: env.Getenv("ANTHROPIC_API_KEY"), AuthToken: env.Getenv("ANTHROPIC_AUTH_TOKEN"), Prices: prices, Ledger: ledger})
	if err != nil {
		return nil, err
	}
	if j.workers < 1 || j.workers > 32 {
		return nil, errors.New("--judge-workers is between 1 and 32")
	}
	if j.maxInput < 2000 {
		return nil, errors.New("--judge-max-input-tokens is at least 2000")
	}
	// The values that the judge takes out of a text before sending it are
	// matched by the secret rules' own patterns (CG-SC-005), whatever the
	// profile turns off and whether the scanner ran or not.
	uc.Judging = &app.SkillJudging{Source: skillsource.Source{}, Judge: judge, Workers: j.workers, MaxInputTokens: j.maxInput, Secrets: rules.Secrets{}}
	return &judgeSession{judge: judge, flags: j}, nil
}

func judgeFlagsSet(set map[string]bool) []string {
	var out []string
	for name := range set {
		if strings.HasPrefix(name, "judge-") {
			out = append(out, "--"+name)
		}
	}
	slices.Sort(out)
	return out
}

// judgedSkill is one skill's judgment with the scanned path it was under.
type judgedSkill struct {
	path string
	domain.SkillJudgment
}

// summary says, in the scan's report, what the judge did: how many skills of
// each outcome, so that nobody reads a skill as judged when it was not, and
// what it cost.
func (s *judgeSession) summary(w io.Writer, skills []judgedSkill) {
	if s == nil {
		return
	}
	js := make([]domain.SkillJudgment, len(skills))
	for i, k := range skills {
		js[i] = k.SkillJudgment
	}
	c := domain.CountJudgments(js)
	l := s.judge.Ledger()
	fmt.Fprintf(w, "\nLLM judge (%s, effort %s): %d skills: %d judged", l.Model, s.flags.effort, c.Skills, c.ByStatus[domain.JudgeJudged])
	if c.InPart > 0 {
		fmt.Fprintf(w, " (%d of them in part: files left out or secret-like values redacted)", c.InPart)
	}
	for _, st := range []domain.JudgeStatus{domain.JudgeSkipped, domain.JudgeRefused, domain.JudgeUnavailable, domain.JudgeInvalid, domain.JudgeBudget, domain.JudgeTooLarge, domain.JudgeUnread} {
		if n := c.ByStatus[st]; n > 0 {
			fmt.Fprintf(w, ", %d %s", n, strings.ReplaceAll(string(st), "_", " "))
		}
	}
	fmt.Fprintln(w)
	if c.Redacted > 0 {
		fmt.Fprintf(w, "  %d secret-like values were redacted from the text sent, in %d places (a file, a skill's name, a skill's findings); a secret in another form is not found\n", c.Redacted, c.RedactedFiles)
	}
	if n := c.Skills - c.ByStatus[domain.JudgeJudged] - c.ByStatus[domain.JudgeSkipped]; n > 0 {
		fmt.Fprintf(w, "  %d skills have no judge verdict: the rules' verdict stands for them (CG-SC-014)\n", n)
	}
	fmt.Fprintf(w, "  %d requests; tokens: input %d, cache write %d, cache read %d, output %d; spent $%.4f (ledger holds $%.4f of the $%.2f cap)\n",
		l.Requests, l.Tokens.Input, l.Tokens.CacheWrite, l.Tokens.CacheRead, l.Tokens.Output, l.Dollars, l.CommittedDollars, l.CapDollars)
	if l.Stopped > 0 {
		fmt.Fprintf(w, "  %d requests were not sent: they would have passed the cap\n", l.Stopped)
	}
	fmt.Fprintf(w, "  system prompt sha256 %s; prices: %s\n", l.PromptSHA256, l.Prices)
}

// judgeReport is the JSON that --judge-report writes. Reasons are the model's
// words, cleaned: they are data, whoever reads this file.
type judgeReport struct {
	Model        string            `json:"model"`
	Effort       string            `json:"effort"`
	MaxTokens    int               `json:"max_tokens"`
	MaxInput     int               `json:"max_input_tokens"`
	PromptSHA256 string            `json:"prompt_sha256"`
	Prices       string            `json:"prices"`
	Requests     int               `json:"requests"`
	NotSent      int               `json:"requests_stopped_by_the_cap"`
	Tokens       judgeReportTokens `json:"tokens"`
	Dollars      float64           `json:"dollars"`
	// Overrun is what requests cost beyond their reservations: not zero means
	// the size bound failed and the judge stopped (ADR-0077).
	Overrun    float64            `json:"overrun_dollars"`
	CapDollars float64            `json:"cap_dollars"`
	Committed  float64            `json:"ledger_committed_dollars"`
	Skills     []judgeReportSkill `json:"skills"`
}

type judgeReportTokens struct {
	Input      int64 `json:"input"`
	CacheWrite int64 `json:"cache_write"`
	CacheRead  int64 `json:"cache_read"`
	Output     int64 `json:"output"`
}

type judgeReportSkill struct {
	Path     string               `json:"path"`
	Skill    string               `json:"skill"`
	Status   string               `json:"status"`
	Detail   string               `json:"detail,omitempty"`
	Class    string               `json:"class,omitempty"`
	Reasons  []string             `json:"reasons,omitempty"`
	Files    []string             `json:"files,omitempty"`
	Sent     int                  `json:"files_sent"`
	InPart   bool                 `json:"judged_in_part"`
	Unlisted int                  `json:"files_not_listed,omitempty"`
	Left     []judgeReportNotSent `json:"files_not_sent,omitempty"`
	// Redacted is where secret-like values were taken out of what was sent,
	// and how many in each place: a file (its text and its name), "." for
	// the skill's own name and folder, and "(scanner findings)" for the
	// rules' findings as the judge was told them.
	Redacted []judgeReportRedacted `json:"files_redacted,omitempty"`
}

type judgeReportRedacted struct {
	Path   string `json:"path"`
	Values int    `json:"values_redacted"`
}

type judgeReportNotSent struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	Reason string `json:"reason"`
}

// writeReport writes the --judge-report file.
func (s *judgeSession) writeReport(skills []judgedSkill) error {
	if s == nil || s.flags.report == "" {
		return nil
	}
	l := s.judge.Ledger()
	r := judgeReport{Model: l.Model, Effort: s.flags.effort, MaxTokens: s.flags.maxTokens, MaxInput: s.flags.maxInput, Overrun: l.OverrunDollars, PromptSHA256: l.PromptSHA256, Prices: l.Prices, Requests: l.Requests, NotSent: l.Stopped,
		Tokens:  judgeReportTokens{l.Tokens.Input, l.Tokens.CacheWrite, l.Tokens.CacheRead, l.Tokens.Output},
		Dollars: l.Dollars, CapDollars: l.CapDollars, Committed: l.CommittedDollars, Skills: []judgeReportSkill{}}
	for _, k := range skills {
		rs := judgeReportSkill{Path: k.path, Skill: k.Skill, Status: string(k.Status), Detail: k.Detail, Sent: k.Sent, InPart: k.Status == domain.JudgeJudged && k.InPart(), Unlisted: k.Unlisted}
		if k.Status == domain.JudgeJudged {
			rs.Class, rs.Reasons, rs.Files = string(k.Verdict.Class), k.Verdict.Reasons, k.Verdict.Files
		}
		for _, n := range k.Left {
			rs.Left = append(rs.Left, judgeReportNotSent{n.Path, n.Size, n.Reason})
		}
		for _, n := range k.Redacted {
			rs.Redacted = append(rs.Redacted, judgeReportRedacted{n.Path, n.Values})
		}
		r.Skills = append(r.Skills, rs)
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.flags.report, append(b, '\n'), 0o600)
}
