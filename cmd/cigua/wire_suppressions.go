package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/ayege/cigua/adapters/inbound/cli"
)

func init() { registry = append(registry, suppressionCommands) }

func suppressionCommands() []cli.Command {
	return []cli.Command{
		{Name: "suppressions list", Summary: "list alert suppressions on a store-mode worker", Run: runSuppressions("list")},
		{Name: "suppressions add", Summary: "hide matching records from alerts for a while (approver key): cigua suppressions add --reason ... --ttl 24h 'agent:spiffe://acme/test'", Run: runSuppressions("add")},
		{Name: "suppressions remove", Summary: "remove a suppression before it expires (approver key)", Run: runSuppressions("remove")},
		{Name: "alerts", Summary: "list alert rules and when each last fired", Run: runSuppressions("rules")},
	}
}

// runSuppressions calls the worker's alerting routes (ADR-0030). Reading
// takes a query or approver key; changing takes an approver key.
func runSuppressions(op string) func(context.Context, *cli.Env, []string) int {
	return func(ctx context.Context, env *cli.Env, args []string) int {
		name := "suppressions " + op
		if op == "rules" {
			name = "alerts"
		}
		fs := cli.Flags(env, name)
		api := fs.String("api", env.Getenv("CIGUA_QUERY_API"), "store-mode worker `URL`")
		collection := fs.String("collection", collFindings, "`COLLECTION`: findings|decisions")
		reason := fs.String("reason", "", "`REASON`: why (required to add)")
		ttl := fs.String("ttl", "24h", "how long the suppression lasts, a `DURATION` (at most 720h)")
		approver := fs.String("as", os.Getenv("USER"), "approver `NAME` on a keyless local API")
		pos, err := cli.Parse(fs, args)
		bad := *api == "" || err != nil || (op == "remove" && len(pos) != 1) || (op == "add" && len(pos) == 0)
		if bad {
			fmt.Fprintln(env.Err, "usage: cigua suppressions list | add --reason R [--ttl 24h] [--collection decisions] QUERY | remove ID; cigua alerts  (--api URL or CIGUA_QUERY_API)")
			return 2
		}
		method, path, body := http.MethodGet, "/v1/suppressions", []byte(nil)
		switch op {
		case "rules":
			path = "/v1/alerts"
		case "add":
			method = http.MethodPost
			body, _ = json.Marshal(map[string]string{"collection": *collection, "query": strings.Join(pos, " "), "reason": *reason, "ttl": *ttl})
		case "remove":
			method, path = http.MethodDelete, path+"/"+pos[0]
		}
		return callAPI(ctx, env, *api, method, path, body, *approver, "CIGUA_APPROVER_KEY", "CIGUA_QUERY_KEY")
	}
}
