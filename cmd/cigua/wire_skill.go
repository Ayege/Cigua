package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/attest"
	"github.com/ayege/cigua/adapters/outbound/store"
	"github.com/ayege/cigua/adapters/outbound/sys"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/ports"
)

func init() { registry = append(registry, skillCommands) }

func skillCommands() []cli.Command {
	return []cli.Command{
		{Name: "skill evaluate", Summary: "scan an Agent Skill and record trusted/revoked by content digest", Run: runSkillEvaluate},
		{Name: "skill revoke", Summary: "revoke trust in a skill digest", Run: runSkillRevoke},
		{Name: "skill list", Summary: "list skill trust decisions", Run: runSkillList},
	}
}

func trustStore(path string) *store.FileTrust {
	if path == "" {
		path = filepath.Join(".cigua", "trust.json")
	}
	return &store.FileTrust{Path: path}
}

func actor() string {
	if u := os.Getenv("GITHUB_ACTOR"); u != "" {
		return u
	}
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	return "cli"
}

func runSkillEvaluate(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "skill evaluate")
	var sf scanFlags
	sf.register(fs)
	sf.judge.register(fs)
	storePath := fs.String("store", "", "trust store `FILE` (default .cigua/trust.json)")
	paths, err := cli.Parse(fs, args)
	if err != nil || len(paths) != 1 {
		fmt.Fprintln(env.Err, "usage: cigua skill evaluate SKILL_DIR")
		return 2
	}
	st, err := attest.ModelStatement(paths[0], nil) // content manifest digest of the skill directory
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	digest := "sha256:" + st.Subjects[0].Digest["sha256"]
	profile, err := cli.LoadProfile(sf.profile)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	scan, _, err := scanEngine(env, sf.plugins, sf.policy)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	judge, err := sf.judge.start(env, fs, scan)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	uc := &app.TrustSkill{Scan: scan, Store: trustStore(*storePath), Clock: sys.Clock{}}
	d, rep, err := uc.Evaluate(ctx, profile, filepath.Base(filepath.Clean(paths[0])), digest, ports.ScanTarget{Kind: "path", Ref: paths[0]}, actor())
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	_ = cli.WriteFindings(env, "table", "", visible(rep.Findings))
	scanned{waived: rep.Waived}.writeWaived(env.Out)
	for _, n := range rep.Notes {
		fmt.Fprintln(env.Err, "note:", n)
	}
	var judged []judgedSkill
	for _, j := range rep.Judged {
		judged = append(judged, judgedSkill{path: paths[0], SkillJudgment: j})
	}
	judge.summary(env.Out, judged)
	if err := judge.writeReport(judged); err != nil {
		fmt.Fprintln(env.Err, "judge report:", err)
		return 2
	}
	fmt.Fprintf(env.Out, "\nskill %s %s: %s (%s)\n", d.Name, digest[:19], d.State, d.Reason)
	if d.State != "trusted" {
		return 1
	}
	return 0
}

func runSkillRevoke(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "skill revoke")
	reason := fs.String("reason", "revoked by operator", "`REASON` for the decision")
	storePath := fs.String("store", "", "trust store `FILE`")
	pos, err := cli.Parse(fs, args)
	if err != nil || len(pos) != 1 {
		fmt.Fprintln(env.Err, "usage: cigua skill revoke sha256:DIGEST --reason ...")
		return 2
	}
	uc := &app.TrustSkill{Store: trustStore(*storePath), Clock: sys.Clock{}}
	d, err := uc.Revoke(ctx, pos[0], *reason, actor())
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 1
	}
	fmt.Fprintf(env.Out, "%s: %s\n", d.Digest, d.State)
	return 0
}

func runSkillList(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "skill list")
	storePath := fs.String("store", "", "trust store `FILE`")
	if err := cli.ParseFlags(fs, args); err != nil {
		return 2
	}
	ds, err := trustStore(*storePath).List(ctx)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	for _, d := range ds {
		fmt.Fprintf(env.Out, "%-24s %-11s %s  %s (%d transitions)\n", d.Name, d.State, d.Digest[:19], d.Reason, len(d.History))
	}
	return 0
}
