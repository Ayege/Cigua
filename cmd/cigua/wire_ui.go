package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/inbound/console"
	"github.com/ayege/cigua/adapters/outbound/consoledata"
	"github.com/ayege/cigua/adapters/outbound/scanapi"
	"github.com/ayege/cigua/adapters/outbound/store"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/domain"
)

func init() { registry = append(registry, uiCommands) }

func uiCommands() []cli.Command {
	return []cli.Command{{Name: "ui", Summary: "web console: approvals, findings, activity, agents, inventory, red teaming, coverage, compliance, audit", Run: runUI}}
}

func runUI(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "ui")
	listen := fs.String("listen", "127.0.0.1:8090", "listen address (loopback only unless --identity-header is set)")
	config := fs.String("config", "", "local mode: directory of SecurityProfile/AgentPolicy/RedTeamCampaign YAML")
	cluster := fs.Bool("cluster", false, "cluster mode: read CRDs and PolicyReports through the Kubernetes API (read-only)")
	scan := fs.String("scan-api", env.Getenv("CIGUA_CONSOLE_SCAN_API"), "cigua-guard Scan API URL for approvals; the approver key is read from CIGUA_CONSOLE_APPROVER_KEY")
	prom := fs.String("prometheus", env.Getenv("CIGUA_CONSOLE_PROMETHEUS"), "Prometheus base URL for guard metrics")
	scorecards := fs.String("scorecards", "bench/scorecards", "Cigua Bench scorecard directory")
	storeAPI := fs.String("store-api", env.Getenv("CIGUA_CONSOLE_STORE_API"), "findings store URL (a guard with -store-dir, or cigua-store) for search and activity; the query key is read from CIGUA_CONSOLE_QUERY_KEY")
	complianceDir := fs.String("compliance", "", "evidence report directory written by `cigua compliance report -o`, or a directory of them")
	auditDir := fs.String("audit", "", "audit log directory (or s3:// location) to verify and show")
	var auditKeys cli.StringList
	fs.Var(&auditKeys, "audit-key", "public key trusted for audit checkpoints (repeatable)")
	idHeader := fs.String("identity-header", "", "trusted user header set by the gateway (OIDC); enables non-loopback listening")
	groupsHeader := fs.String("groups-header", "X-Auth-Request-Groups", "trusted groups header set by the gateway")
	approvers := fs.String("approver-groups", "", "comma-separated groups allowed to decide approvals (gateway mode)")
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
	}
	if st, err := os.Stat(*scorecards); err == nil && st.IsDir() {
		src.Scorecards = store.Scorecards{Dir: *scorecards}
	}
	if *scan != "" {
		src.ScanAPI = &scanapi.Client{BaseURL: strings.TrimRight(*scan, "/"), Token: env.Getenv("CIGUA_CONSOLE_APPROVER_KEY")}
	}
	if *storeAPI != "" {
		src.Store = &scanapi.Client{BaseURL: strings.TrimRight(*storeAPI, "/"), Token: env.Getenv("CIGUA_CONSOLE_QUERY_KEY"), HTTP: &http.Client{Timeout: 20 * time.Second}}
	}

	// Read-only API tokens (e.g. for the Backstage plugin's proxy) can read
	// /api/v1/ JSON and nothing else.
	auth := console.Auth{IdentityHeader: *idHeader, GroupsHeader: *groupsHeader, APITokens: splitCSV(env.Getenv("CIGUA_CONSOLE_API_TOKENS"))}
	for _, g := range strings.Split(*approvers, ",") {
		if g = strings.TrimSpace(g); g != "" {
			auth.ApproverGroups = append(auth.ApproverGroups, g)
		}
	}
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
	srv, err := console.New(&console.Server{Data: src, Catalog: env.Catalog, Controls: controls, Views: catalog.Views(), Auth: auth,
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
	hs := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second}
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
