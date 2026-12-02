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

	"github.com/thureon/thureon/adapters/inbound/cli"
	"github.com/thureon/thureon/adapters/inbound/console"
	"github.com/thureon/thureon/adapters/outbound/consoledata"
	"github.com/thureon/thureon/adapters/outbound/scanapi"
	"github.com/thureon/thureon/adapters/outbound/store"
	"github.com/thureon/thureon/api/v1alpha1"
)

func init() { registry = append(registry, uiCommands) }

func uiCommands() []cli.Command {
	return []cli.Command{{Name: "ui", Summary: "web console: coverage, approvals, agents, inventory, red teaming, detectors", Run: runUI}}
}

func runUI(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "ui")
	listen := fs.String("listen", "127.0.0.1:8090", "listen address (loopback only unless --identity-header is set)")
	config := fs.String("config", "", "local mode: directory of SecurityProfile/AgentPolicy/RedTeamCampaign YAML")
	cluster := fs.Bool("cluster", false, "cluster mode: read CRDs and PolicyReports through the Kubernetes API (read-only)")
	scan := fs.String("scan-api", env.Getenv("THUREON_CONSOLE_SCAN_API"), "thureon-guard Scan API URL for approvals; the approver key is read from THUREON_CONSOLE_APPROVER_KEY")
	prom := fs.String("prometheus", env.Getenv("THUREON_CONSOLE_PROMETHEUS"), "Prometheus base URL for guard metrics")
	scorecards := fs.String("scorecards", "bench/scorecards", "Thureon Bench scorecard directory")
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

	src := &consoledata.Source{ConfigDir: *config, Prometheus: strings.TrimRight(*prom, "/")}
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
		src.ScanAPI = &scanapi.Client{BaseURL: strings.TrimRight(*scan, "/"), Token: env.Getenv("THUREON_CONSOLE_APPROVER_KEY")}
	}

	auth := console.Auth{IdentityHeader: *idHeader, GroupsHeader: *groupsHeader}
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
	srv, err := console.New(&console.Server{Data: src, Catalog: env.Catalog, Auth: auth, Version: env.Version,
		Log: slog.New(slog.NewJSONHandler(env.Err, nil))})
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
		fmt.Fprintf(env.Out, "Thureon console: http://%s/?token=%s\n", lis.Addr(), auth.LocalToken)
	} else {
		fmt.Fprintf(env.Out, "Thureon console on %s (identity from %s)\n", lis.Addr(), *idHeader)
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
