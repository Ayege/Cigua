package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/scanapi"
)

func init() { registry = append(registry, approvalCommands) }

func approvalCommands() []cli.Command {
	return []cli.Command{
		{Name: "approvals list", Summary: "list pending human approvals on a cigua-guard", Run: runApprovals("list")},
		{Name: "approvals approve", Summary: "approve a pending tool call (single use)", Run: runApprovals("approve")},
		{Name: "approvals deny", Summary: "deny a pending tool call", Run: runApprovals("deny")},
	}
}

func runApprovals(op string) func(context.Context, *cli.Env, []string) int {
	return func(ctx context.Context, env *cli.Env, args []string) int {
		fs := cli.Flags(env, "approvals "+op)
		api := fs.String("api", "http://127.0.0.1:8080", "cigua-guard Scan API `URL`")
		reason := fs.String("reason", "", "`REASON` for the decision")
		approver := fs.String("as", os.Getenv("USER"), "approver `NAME`")
		pos, err := cli.Parse(fs, args)
		if err != nil || (op != "list" && len(pos) != 1) {
			fmt.Fprintln(env.Err, "usage: cigua approvals list | approve ID | deny ID [--api URL] [--reason ...]")
			return 2
		}
		method, path, body := http.MethodGet, "/v1/approvals?status=pending", []byte(nil)
		if op != "list" {
			method, path = http.MethodPost, "/v1/approvals/"+pos[0]+"/"+op
			body, _ = json.Marshal(map[string]string{"reason": *reason})
		}
		// Deciding needs an approver key; listing works with either key.
		return callAPI(ctx, env, *api, method, path, body, *approver, "CIGUA_APPROVER_KEY", "CIGUA_API_KEY")
	}
}

// callAPI sends one request with the first set key of keyVars and prints the
// JSON answer indented: 0 on success, 1 on an error status, 2 when the call
// fails. as names the approver on a keyless local API.
func callAPI(ctx context.Context, env *cli.Env, api, method, path string, body []byte, as string, keyVars ...string) int {
	b, code, err := apiClient(env, api, 0, keyVars...).Raw(ctx, method, path, body, http.Header{"X-Cigua-Approver": {as}})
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

// apiClient is the one client of the commands that call a guard or a worker:
// the first set key of keyVars, https or loopback only unless
// CIGUA_ALLOW_INSECURE_HTTP=1, no redirect followed and a capped answer.
// timeout 0 keeps the client's default.
func apiClient(env *cli.Env, api string, timeout time.Duration, keyVars ...string) *scanapi.Client {
	c := &scanapi.Client{BaseURL: api, Token: firstKey(env, keyVars...), AllowInsecureHTTP: allowInsecureHTTP(env)}
	if timeout > 0 {
		c.HTTP = &http.Client{Timeout: timeout}
	}
	return c
}

// allowInsecureHTTP says whether the operator allowed http to a host that is
// not loopback (a service mesh that encrypts).
func allowInsecureHTTP(env *cli.Env) bool { return env.Getenv(scanapi.InsecureHTTPEnv) == "1" }

// firstKey is the value of the first of keyVars that is set.
func firstKey(env *cli.Env, keyVars ...string) string {
	for _, v := range keyVars {
		if k := env.Getenv(v); k != "" {
			return k
		}
	}
	return ""
}
