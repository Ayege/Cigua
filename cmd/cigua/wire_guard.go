package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"time"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/adapters/inbound/httpapi"
	"github.com/ayege/cigua/adapters/inbound/proxy"
	"github.com/ayege/cigua/adapters/outbound/sys"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/internal/wiring"
)

func init() { registry = append(registry, guardCommands) }

func guardCommands() []cli.Command {
	return []cli.Command{
		{Name: "guard", Summary: "local guard: inspect AI assistant / agent traffic to an LLM or MCP upstream", Run: runGuard},
	}
}

func runGuard(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "guard")
	local := fs.Bool("local", false, "run the local reverse-proxy guard (required)")
	listen := fs.String("listen", "127.0.0.1:8787", "listen `ADDR`")
	upstream := fs.String("upstream", "https://api.openai.com", "upstream LLM or MCP base `URL`")
	config := fs.String("config", "", "`DIR` of SecurityProfile/AgentPolicy YAML")
	plugins := fs.String("plugins", "", "plugins `FILE` with Detector endpoints")
	profile := fs.String("profile", "", "profile `NAME` from --config")
	agent := fs.String("agent", "spiffe://local/developer", "SPIFFE `ID` attributed to local traffic")
	noResp := fs.Bool("no-response-inspection", false, "inspect requests only")
	retain := fs.String("retain-blocked-prompts", "", "append blocked prompts to this red-team regression probe `FILE` (opt-in)")
	intelDir := fs.String("intel-dir", defaultIntelDir(env), "threat-intel cache `DIR` for the malicious-package detector (CG-CODE-002)")
	noBuiltins := fs.Bool("no-builtin-detectors", false, "turn off the built-in rules; detection comes from plugins only")
	maxRequest := fs.Int64("max-request-bytes", guard.DefaultMaxRequestBytes, "largest request body inspected, as received or decoded; a larger one is refused with 413")
	sessionKeys := fs.String("session-keys", env.Getenv("CIGUA_SESSION_KEYS_DIR"), "`DIR` of session keys (one file per key id) to verify the session claims an SDK hook signs (ADR-0044)")
	apiListen := fs.String("api-listen", "", "also serve approvals and decision search on this loopback `ADDR`, to the keys in CIGUA_APPROVER_KEYS and CIGUA_QUERY_KEYS")
	storeDir := fs.String("store-dir", "", "keep every decision in a local store in `DIR` (read it with `cigua decisions --store DIR`)")
	allowNoPolicy := fs.Bool("allow-no-agent-policy", false, "start with no AgentPolicy in --config: content is inspected, and tool calls are not decided or recorded")
	if err := cli.ParseFlags(fs, args); err != nil {
		return 2
	}
	if *maxRequest <= 0 {
		fmt.Fprintln(env.Err, "--max-request-bytes must be positive")
		return 2
	}
	if !*local {
		fmt.Fprintln(env.Err, "use `cigua guard --local --upstream URL`; the cluster guard is the cigua-guard binary")
		return 2
	}
	u, err := url.Parse(*upstream)
	if err != nil || u.Host == "" {
		fmt.Fprintln(env.Err, "invalid --upstream")
		return 2
	}
	var principals []httpapi.Principal
	var apiListener net.Listener
	var ownPorts []string
	if *apiListen != "" {
		if principals, err = localPrincipals(env, *apiListen, *listen); err == nil {
			apiListener, err = (&net.ListenConfig{}).Listen(ctx, "tcp", *apiListen)
		}
		if err != nil {
			fmt.Fprintln(env.Err, "--api-listen:", err)
			return 2
		}
		defer func() { _ = apiListener.Close() }()
		_, port, _ := net.SplitHostPort(apiListener.Addr().String())
		if reachesLoopback(ctx, u, port) {
			fmt.Fprintln(env.Err, "--api-listen: --upstream is this listener, so the proxy port would serve approvals")
			return 2
		}
		ownPorts = []string{port}
	}
	if *storeDir != "" {
		if err := ownerOnlyDir(env, *storeDir); err != nil {
			fmt.Fprintln(env.Err, "--store-dir:", err)
			return 2
		}
	}
	g, err := wiring.BuildGuard(ctx, wiring.GuardOptions{StoreDir: *storeDir, OwnPorts: ownPorts, ConfigDir: *config, PluginsFile: *plugins, DefaultProfile: *profile, RegressionFile: *retain, IntelDir: *intelDir,
		RequireAgentPolicy: true, NoBuiltinDetectors: *noBuiltins, SessionKeysDir: *sessionKeys, MaxRequestBytes: *maxRequest, NoResponseInspection: *noResp,
		DecisionLines: env.Err}) // a flagged request passes, so this is where its detections are seen
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	defer g.Close()
	cli.Warn(env, g.Bundle.Warnings...)
	// This guard never reads its policies again, so none now is none for as
	// long as it runs.
	if len(g.Bundle.AgentPolicies) == 0 {
		if !*allowNoPolicy {
			fmt.Fprintln(env.Err, "no AgentPolicy in --config, so no tool call would be decided: add an AgentPolicy to the --config DIR, or pass --allow-no-agent-policy to inspect content only")
			return 2
		}
		cli.Warn(env, "no AgentPolicy: tool calls are not decided or recorded")
	}
	if apiListener != nil {
		defer serveLocalAPI(env, g, principals, apiListener)()
	}
	p := &proxy.Proxy{Engine: g.Engine, Upstream: u, IDs: sys.IDGen{}, Route: "local", Agent: *agent, InspectResponses: !*noResp}
	srv := &http.Server{Addr: *listen, Handler: p.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	go func() {
		<-ctx.Done()
		// The CLI context is already cancelled here; give shutdown its own deadline.
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	fmt.Fprintf(env.Out, "cigua local guard on http://%s -> %s (%d detector(s))\n", *listen, u, len(g.Detectors.Detectors()))
	fmt.Fprintf(env.Out, "point your assistant at it, e.g. OPENAI_BASE_URL=http://%s/v1\n", *listen)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(env.Err, err)
		return 1
	}
	return 0
}

// localPrincipals are who may use the local guard's second listener. It
// releases held calls, so it stays on this host, apart from the port the
// agent talks to, and takes no call without an approver key.
func localPrincipals(env *cli.Env, apiListen, listen string) ([]httpapi.Principal, error) {
	if !httpapi.IsLoopback(apiListen) {
		return nil, errors.New("the address must be a loopback address such as 127.0.0.1:8788")
	}
	if apiListen == listen {
		return nil, errors.New("the address must not be the one --listen serves")
	}
	principals := httpapi.ParsePrincipals("", env.Getenv("CIGUA_APPROVER_KEYS"), env.Getenv("CIGUA_QUERY_KEYS"))
	if !slices.ContainsFunc(principals, func(p httpapi.Principal) bool { return p.Approver }) {
		return nil, errors.New("set CIGUA_APPROVER_KEYS to the key that approves held calls, one the agent does not have")
	}
	return principals, httpapi.CheckPrincipals(principals)
}

// reachesLoopback reports whether u is the given port of this host.
func reachesLoopback(ctx context.Context, u *url.URL, port string) bool {
	if u.Port() != port {
		return false
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, u.Hostname())
	return err != nil || slices.ContainsFunc(ips, func(ip net.IPAddr) bool { return ip.IP.IsLoopback() || ip.IP.IsUnspecified() })
}

// ownerOnlyDir makes dir, for its owner alone, and warns when it already lets
// others in.
func ownerOnlyDir(env *cli.Env, dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Stat(dir)
	if err == nil && fi.Mode().Perm()&0o077 != 0 {
		cli.Warn(env, "--store-dir "+dir+" is open to other users of this host; chmod 700 it")
	}
	return err
}

// serveLocalAPI serves approvals on l, and the store's search when there is
// one. It returns the function that stops it.
func serveLocalAPI(env *cli.Env, g *wiring.Guard, principals []httpapi.Principal, l net.Listener) func() {
	api := &httpapi.API{Engine: g.Engine, IDs: sys.IDGen{}, Principals: principals, Locked: true, ApprovalsOnly: true}
	if g.Store != nil {
		api.Query = &httpapi.QueryAPI{Findings: g.Store.Findings, Decisions: g.Store.Decisions, Catalog: catalog.Default(),
			Views: catalog.Views(), Product: cliProduct(env)}
	}
	srv := &http.Server{Handler: api.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	go func() {
		if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintln(env.Err, err)
		}
	}()
	fmt.Fprintf(env.Out, "approvals on http://%s (cigua approvals list --api http://%s)\n", l.Addr(), l.Addr())
	return func() { _ = srv.Close() }
}
