package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/thureon/thureon/adapters/inbound/cli"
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
		req, _ := http.NewRequestWithContext(ctx, method, *api+path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Thureon-Approver", *approver)
		if k := env.Getenv("THUREON_API_KEY"); k != "" {
			req.Header.Set("Authorization", "Bearer "+k)
		}
		resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		var pretty bytes.Buffer
		if json.Indent(&pretty, b, "", "  ") == nil {
			b = pretty.Bytes()
		}
		fmt.Fprintln(env.Out, string(b))
		if resp.StatusCode >= 300 {
			return 1
		}
		return 0
	}
}
