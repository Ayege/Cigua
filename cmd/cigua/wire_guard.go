package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/adapters/inbound/proxy"
	"github.com/ayege/cigua/adapters/outbound/sys"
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
	g, err := wiring.BuildGuard(ctx, wiring.GuardOptions{ConfigDir: *config, PluginsFile: *plugins, DefaultProfile: *profile, RegressionFile: *retain, IntelDir: *intelDir,
		RequireAgentPolicy: true, NoBuiltinDetectors: *noBuiltins, SessionKeysDir: *sessionKeys, MaxRequestBytes: *maxRequest, NoResponseInspection: *noResp,
		DecisionLines: env.Err}) // a flagged request passes, so this is where its detections are seen
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	defer g.Close()
	cli.Warn(env, g.Bundle.Warnings...)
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
