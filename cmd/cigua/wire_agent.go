package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/containment"
	"github.com/ayege/cigua/api/v1alpha1"
)

func init() { registry = append(registry, agentCommands) }

func agentCommands() []cli.Command {
	return []cli.Command{
		{Name: "agent quarantine", Summary: "kill switch: block all traffic of an agent identity on every listed guard (approver key)", Run: runAgentQuarantine},
		{Name: "agent release", Summary: "lift a runtime quarantine (approver key)", Run: runAgentRelease},
		{Name: "agent grant", Summary: "grant an agent task-scoped tools for a TTL (approver key)", Run: runAgentGrant},
		{Name: "agent containment", Summary: "render AgentPolicy containment into Tetragon, Falco and NetworkPolicy YAML", Run: runAgentContainment},
	}
}

// guardCall sends one approver request to every guard; the kill switch must
// reach all replicas, so a failure on any of them fails the command.
func guardCall(ctx context.Context, env *cli.Env, apis []string, method, path string, body any) int {
	if len(apis) == 0 {
		apis = []string{"http://127.0.0.1:8080"}
	}
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	header := http.Header{}
	if u := env.Getenv("USER"); u != "" && env.Getenv("CIGUA_APPROVER_KEY") == "" {
		header.Set("X-Cigua-Approver", u) // keyless local guard only
	}
	rc := 0
	for _, api := range apis {
		out, code, err := apiClient(env, api, 5*time.Second, "CIGUA_APPROVER_KEY").Raw(ctx, method, path, b, header)
		if err != nil {
			fmt.Fprintf(env.Err, "%s: %v\n", safeURL(api), err)
			rc = 1
			continue
		}
		fmt.Fprintf(env.Out, "%s: %d %s\n", safeURL(api), code, strings.TrimSpace(string(out)))
		if code >= 300 {
			rc = 1
		}
	}
	return rc
}

// safeURL is api for a message: its scheme and host, without the credentials,
// path or query a URL may carry.
func safeURL(api string) string {
	u, err := url.Parse(api)
	if err != nil || u.Host == "" {
		return "(invalid URL)"
	}
	return u.Scheme + "://" + u.Host
}

func runAgentQuarantine(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "agent quarantine")
	var apis cli.StringList
	fs.Var(&apis, "api", "cigua-guard Scan API `URL` (repeat for every replica)")
	agent := fs.String("agent", "", "SPIFFE `ID` to quarantine (exact)")
	reason := fs.String("reason", "", "`REASON`: why (audited)")
	until := fs.String("until", "", "`TIME` it ends, RFC 3339; empty: until released")
	if err := cli.ParseFlags(fs, args); err != nil || *agent == "" || *reason == "" {
		fmt.Fprintln(env.Err, "usage: cigua agent quarantine --agent spiffe://... --reason TEXT [--until RFC3339] --api URL [--api URL ...]")
		return 2
	}
	return guardCall(ctx, env, apis, http.MethodPost, "/v1/quarantine", map[string]string{"agent": *agent, "reason": *reason, "until": *until})
}

func runAgentRelease(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "agent release")
	var apis cli.StringList
	fs.Var(&apis, "api", "cigua-guard Scan API `URL` (repeatable)")
	agent := fs.String("agent", "", "SPIFFE `ID`")
	if err := cli.ParseFlags(fs, args); err != nil || *agent == "" {
		fmt.Fprintln(env.Err, "usage: cigua agent release --agent spiffe://... --api URL")
		return 2
	}
	return guardCall(ctx, env, apis, http.MethodDelete, "/v1/quarantine?agent="+urlQuery(*agent), nil)
}

func runAgentGrant(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "agent grant")
	var apis, tools cli.StringList
	fs.Var(&apis, "api", "cigua-guard Scan API `URL` (repeatable)")
	fs.Var(&tools, "tool", "server/tool `GLOB` (repeatable)")
	agent := fs.String("agent", "", "SPIFFE `ID`")
	ttl := fs.String("ttl", "15m", "`DURATION` the grant lasts")
	maxCalls := fs.Int("max-calls", 0, "calls the agent may make under the grant, counted across all its sessions (in the one session with --session); 0: unlimited")
	session := fs.String("session", "", "bind to one session or task `ID`")
	if err := cli.ParseFlags(fs, args); err != nil || *agent == "" || len(tools) == 0 {
		fmt.Fprintln(env.Err, "usage: cigua agent grant --agent spiffe://... --tool server/tool [--tool ...] [--ttl 15m] [--max-calls N] [--session ID] --api URL")
		return 2
	}
	return guardCall(ctx, env, apis, http.MethodPost, "/v1/grants", map[string]any{"agent": *agent, "tools": []string(tools),
		"ttl": *ttl, "max_calls": *maxCalls, "session": *session})
}

func runAgentContainment(_ context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "agent containment")
	ns := fs.String("n", "default", "`NAMESPACE` of the agent workloads")
	paths, err := cli.Parse(fs, args)
	if err != nil || len(paths) == 0 {
		fmt.Fprintln(env.Err, "usage: cigua agent containment [-n NAMESPACE] agentpolicy.yaml|DIR ...")
		return 2
	}
	n := 0
	for _, p := range paths {
		var policies []*v1alpha1.AgentPolicy
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			b, err := v1alpha1.LoadDir(p)
			if err != nil {
				fmt.Fprintln(env.Err, err)
				return 2
			}
			cli.Warn(env, b.Warnings...)
			policies = b.AgentPolicies
		} else {
			ap, err := v1alpha1.LoadAgentPolicy(p)
			if err != nil {
				fmt.Fprintln(env.Err, err)
				return 2
			}
			cli.Warn(env, ap.Warnings()...)
			policies = []*v1alpha1.AgentPolicy{ap}
		}
		for _, ap := range policies {
			if ap.Spec.Containment == nil {
				continue
			}
			r, err := containment.Render(ap, *ns)
			if err != nil {
				fmt.Fprintln(env.Err, err)
				return 2
			}
			fmt.Fprintf(env.Out, "---\n%s", r.TracingPolicy)
			if r.NetworkPolicy != nil {
				fmt.Fprintf(env.Out, "---\n%s", r.NetworkPolicy)
			}
			fmt.Fprintf(env.Out, "---\n# Falco rules (load with falco -r or the Helm chart's customRules)\n# %s\n",
				strings.ReplaceAll(strings.TrimSpace(string(r.FalcoRules)), "\n", "\n# "))
			n++
		}
	}
	if n == 0 {
		fmt.Fprintln(env.Err, "no AgentPolicy with spec.containment found")
		return 1
	}
	return 0
}

func urlQuery(s string) string {
	return strings.NewReplacer("%", "%25", "&", "%26", "#", "%23", "+", "%2B", " ", "%20", "?", "%3F").Replace(s)
}
