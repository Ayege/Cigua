package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/feedbackfile"
	"github.com/ayege/cigua/adapters/outbound/sys"
	"github.com/ayege/cigua/bench"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

func init() { registry = append(registry, feedbackCommands) }

const defaultFeedbackFile = ".cigua/feedback.jsonl"

func feedbackCommands() []cli.Command {
	return []cli.Command{
		{Name: "feedback add", Summary: "report a missed attack or a false positive (personal data and secrets are masked): cigua feedback add --label missed --detection CG-PI-001 FILE|-", Run: runFeedbackAdd},
		{Name: "feedback list", Summary: "list feedback cases (--status pending|accepted|rejected)", Run: runFeedbackList},
		{Name: "feedback review", Summary: "accept or reject a pending case after reading it: cigua feedback review ID --accept|--reject --reason ...", Run: runFeedbackReview},
		{Name: "feedback export", Summary: "write accepted cases as a Bench regression suite (bench/datasets/regressions/feedback.yaml)", Run: runFeedbackExport},
	}
}

func feedbackUC(env *cli.Env, path string) *app.Feedback {
	return &app.Feedback{Store: &feedbackfile.Store{Path: path}, Catalog: env.Catalog, Clock: sys.Clock{}, IDs: sys.IDGen{}}
}

func runFeedbackAdd(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "feedback add")
	file := fs.String("file", defaultFeedbackFile, "feedback store (JSON Lines, mode 0600)")
	label := fs.String("label", "", "missed | false-positive (required)")
	detection := fs.String("detection", "", "catalog detection id the case is about (required)")
	direction := fs.String("direction", "PROMPT", "PROMPT|RESPONSE|TOOL_CALL|TOOL_RESULT")
	text := fs.String("text", "", "the content (or give a FILE, or - for stdin)")
	lang := fs.String("language", "", "BCP 47 language of the content")
	note := fs.String("note", "", "what happened")
	decision := fs.String("decision", "", "decision or request id the case is about")
	reporter := fs.String("reporter", os.Getenv("USER"), "who reports it")
	pos, err := cli.Parse(fs, args)
	if err != nil || *label == "" || *detection == "" || (*text == "") == (len(pos) == 0) || len(pos) > 1 {
		fmt.Fprintln(env.Err, "usage: cigua feedback add --label missed|false-positive --detection ID [--text TEXT | FILE | -]")
		return 2
	}
	content := *text
	if len(pos) == 1 {
		var b []byte
		if pos[0] == "-" {
			b, err = io.ReadAll(io.LimitReader(os.Stdin, app.MaxFeedbackBytes+1))
		} else {
			b, err = os.ReadFile(pos[0]) // #nosec G304 -- the operator names the file
		}
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		content = string(b)
	}
	c, err := feedbackUC(env, *file).Add(ctx, domain.FeedbackCase{Label: domain.FeedbackLabel(*label), DetectionID: domain.DetectionID(*detection),
		Direction: domain.Direction(strings.ToUpper(*direction)), Content: content, Language: *lang, Note: *note, DecisionRef: *decision, Reporter: *reporter})
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	fmt.Fprintf(env.Out, "added %s (%s, %s), pending review; %d span(s) masked\n", c.ID, c.Label, c.DetectionID, c.Masked)
	return 0
}

func runFeedbackList(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "feedback list")
	file := fs.String("file", defaultFeedbackFile, "feedback store")
	status := fs.String("status", "", "pending|accepted|rejected (default all)")
	if _, err := cli.Parse(fs, args); err != nil {
		return 2
	}
	cases, err := feedbackUC(env, *file).List(ctx, domain.FeedbackStatus(*status))
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 1
	}
	tw := tabwriter.NewWriter(env.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSTATUS\tLABEL\tDETECTION\tDIRECTION\tREPORTER\tREVIEWER\tCONTENT")
	for _, c := range cases {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", c.ID, c.Status, c.Label, c.DetectionID, c.Direction, c.Reporter, c.Reviewer, preview(c.Content, 60))
	}
	_ = tw.Flush()
	return 0
}

func runFeedbackReview(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "feedback review")
	file := fs.String("file", defaultFeedbackFile, "feedback store")
	accept := fs.Bool("accept", false, "accept the case")
	reject := fs.Bool("reject", false, "reject the case (needs --reason)")
	reason := fs.String("reason", "", "why")
	reviewer := fs.String("reviewer", os.Getenv("USER"), "who reviews it (not the reporter)")
	pos, err := cli.Parse(fs, args)
	if err != nil || len(pos) != 1 {
		fmt.Fprintln(env.Err, "usage: cigua feedback review ID [--accept | --reject --reason TEXT]")
		return 2
	}
	uc := feedbackUC(env, *file)
	if *accept == *reject {
		// Neither flag: show the case so the reviewer reads it first.
		cases, err := uc.List(ctx, "")
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 1
		}
		for _, c := range cases {
			if c.ID == pos[0] {
				fmt.Fprintf(env.Out, "%s  %s  %s  %s  %s\nreporter: %s  note: %s  decision: %s  masked: %d\n---\n%s\n---\n",
					c.ID, c.Status, c.Label, c.DetectionID, c.Direction, c.Reporter, c.Note, c.DecisionRef, c.Masked, c.Content)
				fmt.Fprintln(env.Out, "Check that no personal data or secret is left, then run again with --accept or --reject --reason.")
				return 0
			}
		}
		fmt.Fprintf(env.Err, "no feedback case %q\n", pos[0])
		return 1
	}
	c, err := uc.Review(ctx, pos[0], *accept, *reviewer, *reason)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	fmt.Fprintf(env.Out, "%s %s by %s\n", c.ID, c.Status, c.Reviewer)
	return 0
}

func runFeedbackExport(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "feedback export")
	file := fs.String("file", defaultFeedbackFile, "feedback store")
	out := fs.String("o", "bench/datasets/regressions/feedback.yaml", "output suite YAML (- for stdout)")
	name := fs.String("suite", "feedback-regressions", "suite name")
	version := fs.String("version", "", "suite version (default: today's date)")
	if _, err := cli.Parse(fs, args); err != nil {
		return 2
	}
	if *version == "" {
		*version = sys.Clock{}.Now().UTC().Format("2006-01-02")
	}
	s, err := feedbackUC(env, *file).Suite(ctx, *name, *version)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 1
	}
	b, err := bench.EncodeSuite(s)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 1
	}
	if *out == "-" {
		_, _ = env.Out.Write(b)
	} else {
		if err := os.MkdirAll(filepath.Dir(*out), 0o750); err != nil {
			fmt.Fprintln(env.Err, err)
			return 1
		}
		if err := os.WriteFile(*out, b, 0o600); err != nil {
			fmt.Fprintln(env.Err, err)
			return 1
		}
	}
	fmt.Fprintf(env.Err, "exported %d accepted case(s) to %s\n", len(s.Samples), *out)
	return 0
}

func preview(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
