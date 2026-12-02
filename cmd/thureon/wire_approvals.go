package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"

	"github.com/thureon/thureon/adapters/inbound/cli"
	"github.com/thureon/thureon/adapters/outbound/scanapi"
)

func init() { registry = append(registry, approvalCommands) }

func approvalCommands() []cli.Command {
	return []cli.Command{
		{Name: "approvals list", Summary: "list pending human approvals on a thureon-guard", Run: runApprovals("list")},
		{Name: "approvals approve", Summary: "approve a pending tool call (single use)", Run: runApprovals("approve")},
		{Name: "approvals deny", Summary: "deny a pending tool call", Run: runApprovals("deny")},
	}
}

func runApprovals(op string) func(context.Context, *cli.Env, []string) int {
	return func(ctx context.Context, env *cli.Env, args []string) int {
		fs := cli.Flags(env, "approvals "+op)
		api := fs.String("api", "http://127.0.0.1:8080", "thureon-guard Scan API URL")
		reason := fs.String("reason", "", "reason")
		approver := fs.String("as", os.Getenv("USER"), "approver identity")
		pos, err := cli.Parse(fs, args)
		if err != nil || (op != "list" && len(pos) != 1) {
			fmt.Fprintln(env.Err, "usage: thureon approvals list | approve ID | deny ID [--api URL] [--reason ...]")
			return 2
		}
		method, path, body := http.MethodGet, "/v1/approvals?status=pending", []byte(nil)
		if op != "list" {
			method, path = http.MethodPost, "/v1/approvals/"+pos[0]+"/"+op
			body, _ = json.Marshal(map[string]string{"reason": *reason})
		}
		// Deciding needs an approver key; listing works with either key.
		k := env.Getenv("THUREON_APPROVER_KEY")
		if k == "" {
			k = env.Getenv("THUREON_API_KEY")
		}
		c := &scanapi.Client{BaseURL: *api, Token: k}
		b, code, err := c.Raw(ctx, method, path, body, http.Header{"X-Thureon-Approver": {*approver}})
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		var pretty bytes.Buffer
		if json.Indent(&pretty, b, "", "  ") == nil {
			b = pretty.Bytes()
		}
		fmt.Fprintln(env.Out, string(b))
		if code >= 300 {
			return 1
		}
		return 0
	}
}
