package main

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/skilljudge"
	"github.com/ayege/cigua/adapters/outbound/skillsource"
	"github.com/ayege/cigua/core/app"
)

// formatJSON is the one machine-readable format of the estimate.
const formatJSON = "json"

func init() { registry = append(registry, estimateCommands) }

func estimateCommands() []cli.Command {
	return []cli.Command{{Name: "skill judge-estimate", Summary: "the most that rating the skills under PATH with the LLM judge could cost, from file sizes alone (no key, no request)", Run: runJudgeEstimate}}
}

// estimateSkill is one skill of the estimate (--format json).
type estimateSkill struct {
	Path         string  `json:"path"`
	Skill        string  `json:"skill"`
	Dir          string  `json:"dir"`
	Files        int     `json:"files"`
	FilesSent    int     `json:"files_sent"`
	FilesLeft    int     `json:"files_not_sent"`
	Unlisted     int     `json:"files_not_listed"`
	InPart       bool    `json:"judged_in_part"`
	TooLarge     bool    `json:"too_large"`
	PromptTokens int     `json:"prompt_tokens_bound"`
	WorstDollars float64 `json:"worst_dollars"`
}

type estimateReport struct {
	Model string `json:"model"`
	// Effort and PromptSHA256 are the other settings that a run would use (a
	// run's --judge-report holds the same), so that a frozen evaluation can
	// check them before the first request.
	Effort       string `json:"effort"`
	PromptSHA256 string `json:"prompt_sha256"`
	Prices       string `json:"prices"`
	MaxTokens    int    `json:"max_tokens"`
	MaxInput     int    `json:"max_input_tokens"`
	// WorstDollars is every request at its bound and every reply at
	// max_tokens, one attempt for each skill: what the run reserves at most.
	// A request that gets no answer is counted at its worst case again for
	// each attempt, so WorstDollarsWithRetries is that, times the attempts
	// that a skill gets.
	WorstDollars            float64         `json:"worst_dollars"`
	AttemptsPerSkill        int             `json:"attempts_per_skill"`
	WorstDollarsWithRetries float64         `json:"worst_dollars_with_retries"`
	Skills                  []estimateSkill `json:"skills"`
}

// runJudgeEstimate plans what --judge would send for each skill under the
// paths, with the planner the judge itself uses, and prices the worst case
// with the price table the cap uses and the size bound that the run reserves by
// (domain.PromptTokenBound). It reads file names and sizes, never a
// file's content, needs no credential and sends nothing.
func runJudgeEstimate(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "skill judge-estimate")
	var j judgeFlags
	fs.StringVar(&j.model, "judge-model", skilljudge.DefaultModel, "judge model `ID`")
	fs.StringVar(&j.prices, "judge-prices", "", "price table `FILE` (JSON) in place of the built-in Haiku 5.5 list prices")
	fs.StringVar(&j.effort, "judge-effort", skilljudge.DefaultEffort, "judge effort `LEVEL` (recorded in the estimate; it does not change the size)")
	fs.IntVar(&j.maxInput, "judge-max-input-tokens", app.DefaultJudgeInputTokens, "size limit `N` of one skill's request in estimated input tokens")
	fs.IntVar(&j.maxTokens, "judge-max-tokens", skilljudge.DefaultMaxTokens, "max_tokens `N` of a reply")
	format := fs.String("format", "table", "output `FORMAT`: table or json")
	paths, err := cli.Parse(fs, args)
	if err != nil || len(paths) == 0 {
		fmt.Fprintln(env.Err, "usage: cigua skill judge-estimate [flags] PATH...")
		return 2
	}
	if err := cli.CheckFormat(*format, []string{"table", formatJSON}); err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	if err := skilljudge.CheckEffort(j.effort); err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	prices := skilljudge.DefaultPrices()
	if j.prices != "" {
		if prices, err = skilljudge.LoadPrices(j.prices); err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
	}
	if prices.Model != j.model {
		fmt.Fprintf(env.Err, "no price for model %q (the price table is for %q): give a price file with --judge-prices\n", j.model, prices.Model)
		return 2
	}
	if j.maxInput < 2000 || j.maxTokens < 1 {
		fmt.Fprintln(env.Err, "--judge-max-input-tokens is at least 2000 and --judge-max-tokens at least 1")
		return 2
	}
	uc := &app.SkillJudging{Source: skillsource.Source{}, MaxInputTokens: j.maxInput}
	rep := estimateReport{Model: j.model, Effort: j.effort, PromptSHA256: skilljudge.RubricSHA256(), Prices: prices.Source + ", read " + prices.Date, MaxTokens: j.maxTokens, MaxInput: j.maxInput, Skills: []estimateSkill{}}
	var worst int64
	for _, p := range paths {
		ests, err := uc.Estimate(ctx, p, skilljudge.OverheadBytes())
		if err != nil {
			fmt.Fprintf(env.Err, "%s: %v\n", p, err)
			return 2
		}
		for _, e := range ests {
			s := estimateSkill{Path: p, Skill: e.Skill, Dir: e.Dir, Files: e.Files, FilesSent: e.Sent, FilesLeft: len(e.Left), Unlisted: e.Unlisted,
				InPart: !e.TooLarge && (len(e.Left) > 0 || e.Unlisted > 0), TooLarge: e.TooLarge, PromptTokens: e.PromptTokens}
			if !e.TooLarge {
				n := prices.Worst(int64(e.PromptTokens), int64(j.maxTokens))
				worst += n
				s.WorstDollars = skilljudge.Dollars(n)
			}
			rep.Skills = append(rep.Skills, s)
		}
	}
	rep.WorstDollars = skilljudge.Dollars(worst)
	rep.AttemptsPerSkill = skilljudge.DefaultAttempts
	rep.WorstDollarsWithRetries = skilljudge.Dollars(worst * skilljudge.DefaultAttempts)
	if *format == formatJSON {
		enc := json.NewEncoder(env.Out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		return 0
	}
	writeEstimate(env, rep)
	return 0
}

func writeEstimate(env *cli.Env, rep estimateReport) {
	var inPart, tooLarge, tokens int
	for _, s := range rep.Skills {
		if s.InPart {
			inPart++
		}
		if s.TooLarge {
			tooLarge++
		}
		tokens += s.PromptTokens
	}
	fmt.Fprintf(env.Out, "LLM judge estimate (%s, no rule findings, no skip test): %d skills, %d would be judged in part, %d could not be sent at all\n", rep.Model, len(rep.Skills), inPart, tooLarge)
	fmt.Fprintf(env.Out, "  prompt tokens, upper bound: %d; max_tokens per reply: %d; prices: %s\n", tokens, rep.MaxTokens, rep.Prices)
	fmt.Fprintf(env.Out, "  worst case: $%.4f (every request at its bound, one token a byte of the text the model sees; every reply at max_tokens; nothing cached)\n", rep.WorstDollars)
	fmt.Fprintf(env.Out, "  with retries: $%.4f (every skill's %d attempts get no answer, each counted at its worst case)\n", rep.WorstDollarsWithRetries, rep.AttemptsPerSkill)
}
