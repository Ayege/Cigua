package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/feedbackfile"
	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/adapters/outbound/scanapi"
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
	file := fs.String("file", defaultFeedbackFile, "feedback store `FILE` (JSON Lines, mode 0600)")
	api := fs.String("api", "", "store-mode worker `URL`: keep cases there instead of --file (keys: CIGUA_APPROVER_KEY, CIGUA_QUERY_KEY)")
	label := fs.String("label", "", "`LABEL`: missed | false-positive (required)")
	detection := fs.String("detection", "", "catalog detection `ID` the case is about (required)")
	direction := fs.String("direction", "PROMPT", "`DIRECTION`: PROMPT|RESPONSE|TOOL_CALL|TOOL_RESULT")
	text := fs.String("text", "", "`TEXT` of the content (or give a FILE, or - for stdin)")
	lang := fs.String("language", "", "BCP 47 `LANGUAGE` of the content")
	note := fs.String("note", "", "`TEXT`: what happened")
	decision := fs.String("decision", "", "decision or request `ID` the case is about")
	reporter := fs.String("reporter", os.Getenv("USER"), "`NAME`: who reports it")
	maskEP := fs.String("mask-endpoint", env.Getenv("CIGUA_FEEDBACK_MASK_ENDPOINT"), "ml-detectors (Presidio) endpoint `HOST:PORT` that also masks names and places before the case is stored")
	maskTransport := pluginrt.TransportFlags(fs, "mask-")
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
	if *api != "" {
		body, _ := json.Marshal(map[string]string{"label": *label, "detection": *detection, "direction": *direction, "content": content,
			"language": *lang, "note": *note, "decision": *decision})
		return callAPI(ctx, env, *api, http.MethodPost, "/v1/feedback", body, *reporter, "CIGUA_APPROVER_KEY", "CIGUA_QUERY_KEY")
	}
	uc := feedbackUC(env, *file)
	if *maskEP != "" {
		g, err := pluginrt.NewGRPCDetectors(ctx, []pluginrt.PluginSpec{maskTransport(pluginrt.PluginSpec{Name: "mask", Kind: "Detector", Endpoint: *maskEP})})
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		defer g.Close()
		uc.Masker, uc.MaskDetector = g, "mask"
	}
	c, err := uc.Add(ctx, domain.FeedbackCase{Label: domain.FeedbackLabel(*label), DetectionID: domain.DetectionID(*detection),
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
	file := fs.String("file", defaultFeedbackFile, "feedback store `FILE`")
	api := fs.String("api", "", "store-mode worker `URL`: keep cases there instead of --file (keys: CIGUA_APPROVER_KEY, CIGUA_QUERY_KEY)")
	status := fs.String("status", "", "`STATUS`: pending|accepted|rejected (default all)")
	if _, err := cli.Parse(fs, args); err != nil {
		return 2
	}
	cases, err := listFeedback(ctx, env, *api, *file, domain.FeedbackStatus(*status))
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 1
	}
	tw := tabwriter.NewWriter(env.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSTATUS\tACCEPTS\tLABEL\tDETECTION\tDIRECTION\tREPORTER\tREVIEWER\tCONTENT")
	for _, c := range cases {
		accepts := "-"
		if c.Status == domain.FeedbackPending {
			accepts = fmt.Sprintf("%d/%d", len(c.Approvals), c.Quorum.Reviewers)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", c.ID, c.Status, accepts, c.Label, c.DetectionID, c.Direction, c.Reporter, c.Reviewer, preview(c.Content, 60))
	}
	_ = tw.Flush()
	return 0
}

func runFeedbackReview(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "feedback review")
	file := fs.String("file", defaultFeedbackFile, "feedback store `FILE`")
	api := fs.String("api", "", "store-mode worker `URL`: keep cases there instead of --file (keys: CIGUA_APPROVER_KEY, CIGUA_QUERY_KEY)")
	accept := fs.Bool("accept", false, "accept the case")
	reject := fs.Bool("reject", false, "reject the case (needs --reason)")
	reason := fs.String("reason", "", "`REASON`: why")
	reviewer := fs.String("reviewer", os.Getenv("USER"), "`NAME`: who reviews it (not the reporter)")
	pos, err := cli.Parse(fs, args)
	if err != nil || len(pos) != 1 {
		fmt.Fprintln(env.Err, "usage: cigua feedback review ID [--accept | --reject --reason TEXT]")
		return 2
	}
	uc := feedbackUC(env, *file)
	if *accept == *reject {
		// Neither flag: show the case so the reviewer reads it first.
		cases, err := listFeedback(ctx, env, *api, *file, "")
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 1
		}
		for _, c := range cases {
			if c.ID == pos[0] {
				fmt.Fprintf(env.Out, "%s  %s  %s  %s  %s\nreporter: %s  note: %s  decision: %s  masked: %d\n",
					c.ID, c.Status, c.Label, c.DetectionID, c.Direction, c.Reporter, c.Note, c.DecisionRef, c.Masked)
				if c.Status == domain.FeedbackPending && c.Quorum.Reviewers > 1 {
					fmt.Fprintln(env.Out, waiting(c))
				}
				fmt.Fprintf(env.Out, "---\n%s\n---\n", c.Content)
				fmt.Fprintln(env.Out, "Check that no personal data or secret is left, then run again with --accept or --reject --reason.")
				return 0
			}
		}
		fmt.Fprintf(env.Err, "no feedback case %q\n", pos[0])
		return 1
	}
	if *api != "" {
		body, _ := json.Marshal(map[string]any{"accept": *accept, "reason": *reason})
		return callAPI(ctx, env, *api, http.MethodPost, "/v1/feedback/"+url.PathEscape(pos[0])+"/review", body, *reviewer, "CIGUA_APPROVER_KEY")
	}
	c, err := uc.Review(ctx, pos[0], *accept, *reviewer, *reason)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	if c.Status == domain.FeedbackPending {
		fmt.Fprintf(env.Out, "%s still pending: %s\n", c.ID, waiting(c))
		return 0
	}
	fmt.Fprintf(env.Out, "%s %s by %s\n", c.ID, c.Status, c.Reviewer)
	return 0
}

// waiting says how many reviewers a case needs, why, and who accepted it
// so far (B281).
func waiting(c domain.FeedbackCase) string {
	names := make([]string, 0, len(c.Approvals))
	for _, a := range c.Approvals {
		names = append(names, a.Reviewer)
	}
	return fmt.Sprintf("needs %d reviewers (%s); accepted so far by: %s", c.Quorum.Reviewers,
		strings.Join(c.Quorum.Reasons, "; "), strings.Join(names, ", "))
}

func runFeedbackExport(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "feedback export")
	file := fs.String("file", defaultFeedbackFile, "feedback store `FILE`")
	api := fs.String("api", "", "store-mode worker `URL`: keep cases there instead of --file (keys: CIGUA_APPROVER_KEY, CIGUA_QUERY_KEY)")
	out := fs.String("o", "bench/datasets/regressions/feedback.yaml", "output suite YAML `FILE` (- for stdout)")
	name := fs.String("suite", "feedback-regressions", "suite `NAME`")
	version := fs.String("version", "", "suite `VERSION` (default: today's date)")
	if _, err := cli.Parse(fs, args); err != nil {
		return 2
	}
	if *version == "" {
		*version = sys.Clock{}.Now().UTC().Format("2006-01-02")
	}
	cases, err := listFeedback(ctx, env, *api, *file, domain.FeedbackAccepted)
	s := app.FeedbackSuite(cases, *name, *version)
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

// listFeedback reads cases from the feedback file or, with api set, from a
// store-mode worker (an approver key is needed to receive the content).
func listFeedback(ctx context.Context, env *cli.Env, api, file string, status domain.FeedbackStatus) ([]domain.FeedbackCase, error) {
	if api == "" {
		return feedbackUC(env, file).List(ctx, status)
	}
	k := env.Getenv("CIGUA_APPROVER_KEY")
	if k == "" {
		k = env.Getenv("CIGUA_QUERY_KEY")
	}
	c := &scanapi.Client{BaseURL: api, Token: k}
	b, code, err := c.Raw(ctx, http.MethodGet, "/v1/feedback?status="+url.QueryEscape(string(status)), nil, http.Header{"X-Cigua-Approver": {os.Getenv("USER")}})
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("feedback API: %d %s", code, strings.TrimSpace(string(b)))
	}
	var resp struct {
		Content bool `json:"content"`
		Cases   []struct {
			ID, Label, Detection, Direction, Content, Language, Note, Decision, Reporter, Status, Reviewer, Reason string
			Masked                                                                                                 int
			Time                                                                                                   time.Time
			Approvals                                                                                              []domain.FeedbackApproval
			Quorum                                                                                                 domain.FeedbackQuorum
		} `json:"cases"`
	}
	if err := json.Unmarshal(b, &resp); err != nil {
		return nil, err
	}
	if !resp.Content && status == domain.FeedbackAccepted {
		return nil, fmt.Errorf("the worker withheld case content: export needs an approver key (CIGUA_APPROVER_KEY)")
	}
	out := make([]domain.FeedbackCase, 0, len(resp.Cases))
	for _, x := range resp.Cases {
		out = append(out, domain.FeedbackCase{ID: x.ID, Time: x.Time, Label: domain.FeedbackLabel(x.Label), DetectionID: domain.DetectionID(x.Detection),
			Direction: domain.Direction(x.Direction), Content: x.Content, Language: x.Language, Note: x.Note, DecisionRef: x.Decision,
			Reporter: x.Reporter, Masked: x.Masked, Status: domain.FeedbackStatus(x.Status), Reviewer: x.Reviewer, Reason: x.Reason,
			Approvals: x.Approvals, Quorum: x.Quorum})
	}
	return out, nil
}
