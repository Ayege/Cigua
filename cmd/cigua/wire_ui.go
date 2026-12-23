package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/inbound/console"
	"github.com/ayege/cigua/adapters/outbound/consoledata"
	"github.com/ayege/cigua/adapters/outbound/opa"
	"github.com/ayege/cigua/adapters/outbound/scanapi"
	"github.com/ayege/cigua/adapters/outbound/store"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/internal/commalist"
	"github.com/ayege/cigua/internal/wiring"
	"github.com/ayege/cigua/redteam"
)

func init() { registry = append(registry, uiCommands) }

func uiCommands() []cli.Command {
	return []cli.Command{{Name: "ui", Summary: "web console: approvals, alerts, findings, activity, tool calls, agents, routes, inventory, supply chain, threat intel, red teaming, coverage, plugins, benchmarks, compliance, audit", Run: runUI}}
}

func runUI(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "ui")
	listen := fs.String("listen", "127.0.0.1:8090", "listen `ADDR` (loopback only unless --identity-header is set)")
	config := fs.String("config", "", "local mode: `DIR` of SecurityProfile/AgentPolicy/RedTeamCampaign YAML")
	cluster := fs.Bool("cluster", false, "cluster mode: read CRDs and PolicyReports through the Kubernetes API (read-only)")
	policyNS := fs.String("policy-namespaces", v1alpha1.DefaultPolicyNamespace, "cluster mode: comma-separated `NAMESPACES` whose SecurityProfiles, AgentPolicies, GatewayPolicies and AgentQuarantines count, as the operator's -policy-namespaces (ADR-0047); objects elsewhere are not shown")
	scan := fs.String("scan-api", env.Getenv("CIGUA_CONSOLE_SCAN_API"), "cigua-guard Scan API `URL` for approvals; the approver key is read from CIGUA_CONSOLE_APPROVER_KEY")
	prom := fs.String("prometheus", env.Getenv("CIGUA_CONSOLE_PROMETHEUS"), "Prometheus base `URL` for guard metrics")
	scorecards := fs.String("scorecards", "", "Cigua Bench scorecard `DIR` (default "+wiring.ScorecardDirDefault+")")
	storeAPI := fs.String("store-api", env.Getenv("CIGUA_CONSOLE_STORE_API"), "findings store `URL` (a guard with -store-dir, or cigua-store) for search and activity; the query key is read from CIGUA_CONSOLE_QUERY_KEY")
	plugins := fs.String("plugins", "", "deployed plugins `FILE` (detectors, scanners, extractors) the guards run, so coverage rates the detectors that run: a plugin is rated as configured only, as `cigua coverage` rates one it was not asked to probe (default: plugins.yaml in the working directory, else the built-in reference scanners)")
	pluginIndex := fs.String("plugin-index", "", "plugin index `FILE` with the ids each plugin covers (default "+wiring.PluginIndexDefault+")")
	complianceDir := fs.String("compliance", "", "`DIR`: an evidence report directory (cigua compliance report -o), or a directory of them")
	intelDir := fs.String("intel", defaultIntelDir(env), "`DIR`: the threat-intel cache (cigua intel sync); used when it exists or is given")
	trustFile := fs.String("trust", filepath.Join(".cigua", "trust.json"), "`FILE`: the local skill trust store (cigua skill evaluate); cluster mode reads SkillTrust")
	auditDir := fs.String("audit", "", "audit log `LOCATION`, a directory or s3:// location, to verify and show")
	viewsFile := fs.String("views-file", env.Getenv("CIGUA_CONSOLE_VIEWS_FILE"), "`FILE`: saved views added to catalog/views.yaml (same format; a shipped name is refused); give the store the same file with -views-file")
	var auditKeys, invPaths cli.StringList
	fs.Var(&invPaths, "inventory", "`PATH`: local mode: inventory this source tree and run the posture rules on it, like cigua posture (repeatable; rescanned every 5 minutes)")
	fs.Var(&auditKeys, "audit-key", "public key `FILE` trusted for audit checkpoints (repeatable)")
	idHeader := fs.String("identity-header", "", "trusted user `HEADER` set by the gateway (OIDC); enables non-loopback listening")
	groupsHeader := fs.String("groups-header", "X-Auth-Request-Groups", "trusted groups `HEADER` set by the gateway")
	approvers := fs.String("approver-groups", "", "comma-separated `GROUPS` allowed to decide approvals (gateway mode)")
	if _, err := cli.Parse(fs, args); err != nil {
		return 2
	}
	if *idHeader == "" && !loopback(*listen) {
		fmt.Fprintln(env.Err, "refusing to listen on a non-loopback address without --identity-header (put the console behind the gateway's OIDC)")
		return 2
	}

	keys, err := loadPubs(auditKeys)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	views, err := wiring.LoadViews(*viewsFile, env.Catalog)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	src := &consoledata.Source{ConfigDir: *config, Prometheus: strings.TrimRight(*prom, "/"), ComplianceDir: *complianceDir,
		AuditDir: *auditDir, AuditKeys: keys, Getenv: env.Getenv}
	if *cluster {
		cfg, err := ctrl.GetConfig()
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		s := runtime.NewScheme()
		_ = clientgoscheme.AddToScheme(s)
		_ = v1alpha1.AddToScheme(s)
		c, err := client.New(cfg, client.Options{Scheme: s})
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		src.Cluster = c
		src.PolicyNamespaces = v1alpha1.PolicyNamespaces(v1alpha1.DefaultPolicyNamespace, *policyNS)
	}
	// The scorecards are found as cigua coverage finds them; a
	// --scorecards that is not a directory leaves them unconfigured.
	if dir := wiring.ScorecardDir(*scorecards); dir != "" {
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			src.Scorecards, src.ScorecardsDir = store.Scorecards{Dir: dir}, dir
		}
	}
	// Optional local sources: used when given explicitly or when they exist.
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	if _, err := os.Stat(*intelDir); err == nil || given["intel"] {
		src.IntelDir = *intelDir
	}
	if _, err := os.Stat(*trustFile); err == nil || given["trust"] {
		src.TrustFile = *trustFile
	}
	if len(invPaths) > 0 && !*cluster {
		pol, err := opa.New()
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		src.Discover, src.InventoryPaths = localDiscoverer(env, pol, invPaths, *trustFile, src.IntelDir), invPaths
	}
	if *scan != "" {
		src.ScanAPI = &scanapi.Client{BaseURL: strings.TrimRight(*scan, "/"), Token: env.Getenv("CIGUA_CONSOLE_APPROVER_KEY")}
	}
	// Coverage is rated as `cigua coverage --scan-api` rates it without
	// --probe: the built-in rules, the reference scanners and the plugins
	// file, and whether the guard binds reasoning items. A plugin the
	// console does not ask counts as configured only; the scorecards are
	// the snapshot's.
	src.Coverage = guardCoverage{files: wiring.CoverageFiles{Plugins: *plugins, Index: wiring.PluginIndexPath(*pluginIndex)}, guard: src.ScanAPI}
	if *storeAPI != "" {
		src.Store = &scanapi.Client{BaseURL: strings.TrimRight(*storeAPI, "/"), Token: env.Getenv("CIGUA_CONSOLE_QUERY_KEY"), HTTP: &http.Client{Timeout: 20 * time.Second}}
	}

	// Read-only API tokens (e.g. for the Backstage plugin's proxy) can read
	// /api/v1/ JSON and nothing else.
	auth := console.Auth{IdentityHeader: *idHeader, GroupsHeader: *groupsHeader, APITokens: commalist.Split(env.Getenv("CIGUA_CONSOLE_API_TOKENS")),
		ApproverGroups: commalist.Split(*approvers)}
	if *idHeader == "" {
		b := make([]byte, 24)
		_, _ = rand.Read(b)
		auth.LocalToken = hex.EncodeToString(b)
	}
	ctl := catalog.DefaultControls()
	var controls []domain.Control
	for _, f := range ctl.Frameworks {
		controls = append(controls, ctl.For(f.ID)...)
	}
	srv, err := console.New(&console.Server{Data: src, Catalog: env.Catalog, Controls: controls, Views: views, Probes: probeLibrary(env.Catalog), Auth: auth,
		Version: env.Version, Log: slog.New(slog.NewJSONHandler(env.Err, nil))})
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	lis, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	hs := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}
	if auth.LocalToken != "" {
		fmt.Fprintf(env.Out, "Cigua console: http://%s/?token=%s\n", lis.Addr(), auth.LocalToken)
	} else {
		fmt.Fprintf(env.Out, "Cigua console on %s (identity from %s)\n", lis.Addr(), *idHeader)
	}
	go func() {
		<-ctx.Done()
		// ctx is already done here; keep its values but not its cancellation.
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()
	if err := hs.Serve(lis); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(env.Err, err)
		return 1
	}
	return 0
}

// loopback reports whether addr only accepts local connections.
func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// probeLibrary is the built-in red-team attack library for the console, as
// metadata only: prompts and canaries are not shown.
func probeLibrary(cat *domain.Catalog) []console.Probe {
	specs, err := redteam.Builtin()
	if err != nil {
		return nil
	}
	out := make([]console.Probe, 0, len(specs))
	for _, s := range specs {
		category := string(s.Category)
		if e, ok := cat.Lookup(s.DetectionID); ok && category == "" {
			category = string(e.Category) // probes inherit their id's category
		}
		out = append(out, console.Probe{ID: s.ID, Detection: string(s.DetectionID), Category: category, Source: s.Source,
			Suites: s.Suites, Tags: s.Tags, Turns: len(s.Turns)})
	}
	return out
}

// guardCoverage is the console's coverage input: files, with whether the
// guard behind --scan-api binds encrypted reasoning items, read from its
// GET /v1/status each time coverage is rated, as `cigua coverage
// --scan-api` reads it. Without --scan-api the guard's default (binding
// on) is assumed, as `cigua coverage` assumes it; a status that cannot be
// read leaves CG-AG-009 without a control.
type guardCoverage struct {
	files wiring.CoverageFiles
	guard *scanapi.Client // nil: no --scan-api
}

// Inputs implements console.CoverageInputs.
func (g guardCoverage) Inputs(ctx context.Context, b *v1alpha1.Bundle) (app.CoverageInput, app.ProtectionConfig, error) {
	f := g.files
	var unread error
	if g.guard != nil {
		bind, err := reasoningBind(ctx, g.guard)
		f.NoReasoningBinding, unread = !bind, err
	}
	in, pc, err := f.Inputs(ctx, b)
	if err == nil && unread != nil {
		delete(in.Deterministic, "CG-AG-009")
		in.Unresolved["CG-AG-009"] = "the guard's status (GET /v1/status) could not be read, so whether it binds reasoning items is not known: " + unread.Error()
	}
	return in, pc, err
}

// reasoningBind reads -reasoning-bind from the guard's GET /v1/status.
func reasoningBind(ctx context.Context, c *scanapi.Client) (bool, error) {
	b, code, err := c.Raw(ctx, http.MethodGet, "/v1/status", nil, nil)
	if err != nil {
		return false, err
	}
	if code != http.StatusOK {
		return false, fmt.Errorf("HTTP %d", code)
	}
	var st struct {
		ReasoningBind *bool `json:"reasoning_bind"`
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return false, err
	}
	if st.ReasoningBind == nil {
		return false, errors.New("the status does not say")
	}
	return *st.ReasoningBind, nil
}
