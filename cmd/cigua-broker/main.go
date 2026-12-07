// Command cigua-broker mints short-lived, audience-bound upstream
// credentials for agents (Phase 17, SEC-06). It runs as its own Deployment
// with its own service account: agents never reach it; the guard asks for a
// credential per call over mTLS and injects it into the upstream request.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/ayege/cigua/adapters/outbound/credentials"
	"github.com/ayege/cigua/adapters/outbound/sys"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/ports"
)

var version = "0.0.0-dev"

func main() {
	listen := flag.String("listen", ":8443", "mTLS listen address for POST /v1/mint")
	metricsAddr := flag.String("metrics", ":9090", "Prometheus metrics and health listen address (plain HTTP)")
	config := flag.String("config", "/etc/cigua/broker/broker.yaml", "broker configuration (sources, grants)")
	cert := flag.String("tls-cert", "/var/run/spiffe/svid.pem", "X.509-SVID certificate")
	key := flag.String("tls-key", "/var/run/spiffe/svid_key.pem", "X.509-SVID key")
	bundle := flag.String("tls-bundle", "/var/run/spiffe/bundle.pem", "SPIFFE trust bundle")
	callers := flag.String("allowed-callers", "", "comma-separated SPIFFE ids (trailing * allowed) that may request credentials, e.g. the guard")
	audit := flag.String("audit-log", "-", "append-only mint audit log (JSON lines); - for stdout")
	flag.Parse()
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil)).With("component", "cigua-broker", "version", version)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, log, options{listen: *listen, metrics: *metricsAddr, config: *config, tls: credentials.TLSFiles{Cert: *cert, Key: *key, Bundle: *bundle},
		callers: splitList(*callers), audit: *audit}); err != nil {
		log.Error("cigua-broker", "err", err)
		os.Exit(1)
	}
}

type options struct {
	listen, metrics, config, audit string
	tls                            credentials.TLSFiles
	callers                        []string
}

func run(ctx context.Context, log *slog.Logger, o options) error {
	if len(o.callers) == 0 {
		return errors.New("--allowed-callers is required: no caller would be allowed")
	}
	cfg, err := credentials.LoadConfig(o.config)
	if err != nil {
		return err
	}
	var kube kubernetes.Interface
	if needsKube(cfg) {
		rc, err := rest.InClusterConfig()
		if err != nil {
			// Outside a cluster (development, e2e): $KUBECONFIG or ~/.kube/config.
			rules := clientcmd.NewDefaultClientConfigLoadingRules()
			if rc, err = clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{}).ClientConfig(); err != nil {
				return err
			}
		}
		if kube, err = kubernetes.NewForConfig(rc); err != nil {
			return err
		}
	}
	sources, err := cfg.Build(credentials.Deps{Kube: kube})
	if err != nil {
		return err
	}
	auditor, err := credentials.NewFileAuditor(o.audit)
	if err != nil {
		return err
	}
	defer func() { _ = auditor.Close() }()
	mint := &app.MintCredential{Sources: sources, Grant: cfg.GrantCheck(), Auditor: auditor, Clock: sys.Clock{},
		MaxTTL: time.Duration(cfg.MaxTTL), RatePerMinute: cfg.RatePerMinute}
	tlsCfg, err := credentials.ServerTLS(o.tls, o.callers)
	if err != nil {
		return err
	}
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	s := newServer(mint, o.callers, log, reg)
	api := &http.Server{Addr: o.listen, Handler: s.handler(), TLSConfig: tlsCfg, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	met := &http.Server{Addr: o.metrics, Handler: mux, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 2 * time.Minute}
	errc := make(chan error, 2)
	go func() { errc <- api.ListenAndServeTLS("", "") }()
	go func() { errc <- met.ListenAndServe() }()
	log.Info("cigua-broker ready", "listen", o.listen, "sources", len(sources), "grants", len(cfg.Grants), "callers", o.callers)
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	_ = api.Shutdown(sctx)
	_ = met.Shutdown(sctx)
	return nil
}

func needsKube(c credentials.Config) bool {
	for _, s := range c.Sources {
		if s.Type == "kubernetesSecret" {
			return true
		}
	}
	return false
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

var _ ports.CredentialBroker = (*app.MintCredential)(nil)
