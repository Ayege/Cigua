// Command thureon-worker processes CloudEvents from the bus (Knative Trigger
// subscriber, scaled by KEDA): scan requests for artifacts and raw scanner
// output, publishing OCSF findings to K_SINK.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/thureon/thureon/adapters/inbound/events"
	outevents "github.com/thureon/thureon/adapters/outbound/events"
	"github.com/thureon/thureon/adapters/outbound/intel"
	"github.com/thureon/thureon/adapters/outbound/opa"
	"github.com/thureon/thureon/adapters/outbound/pluginrt"
	"github.com/thureon/thureon/adapters/outbound/sys"
	"github.com/thureon/thureon/adapters/present/ocsf"
	"github.com/thureon/thureon/catalog"
	"github.com/thureon/thureon/core/app"
	"github.com/thureon/thureon/core/ports"
)

var version = "0.0.0-dev"

func main() {
	addr := flag.String("listen", ":8080", "CloudEvents receiver address")
	plugins := flag.String("plugins", "", "plugins file (Scanner plugins)")
	intelDir := flag.String("intel-dir", os.Getenv("THUREON_INTEL_DIR"), "threat-intel cache to keep registry name lists in (shared with the guard, e.g. a volume)")
	names := flag.Bool("sync-names", false, "sync the PyPI and npm name lists into -intel-dir for the hallucinated-package check (TH-CODE-004)")
	interval := flag.Duration("intel-interval", 24*time.Hour, "how often to sync the name lists")
	flag.Parse()
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cat := catalog.Default()
	cfg, _, err := pluginrt.ResolveConfig(*plugins)
	if err != nil {
		log.Error("plugins", "err", err)
		os.Exit(1)
	}
	scanners, err := pluginrt.NewProcessScanners(cfg.OfKind("Scanner"))
	if err != nil {
		log.Error("scanners", "err", err)
		os.Exit(1)
	}
	pol, err := opa.New()
	if err != nil {
		log.Error("policy", "err", err)
		os.Exit(1)
	}
	var pub ports.FindingPublisher
	if sink := os.Getenv("K_SINK"); sink != "" {
		pub = &outevents.CloudEvents{Sink: sink, Source: "thureon/worker", Catalog: cat,
			Product: ocsf.Product{Name: "Thureon", Vendor: "Thureon", Version: version}}
	} else {
		log.Warn("K_SINK is not set: findings are not forwarded")
	}
	rc := &events.Receiver{Catalog: cat, Publisher: pub, IDs: sys.IDGen{},
		Scan: &app.ScanArtifact{Scanners: scanners, Policy: pol, Publisher: pub, Catalog: cat, Clock: sys.Clock{}, IDs: sys.IDGen{}}}
	mux := http.NewServeMux()
	mux.Handle("/", rc)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	if *names && *intelDir != "" {
		go syncNames(ctx, log, *intelDir, *interval)
	}
	log.Info("thureon-worker ready", "listen", *addr, "scanners", len(scanners.Scanners()))
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("serve", "err", err)
		os.Exit(1)
	}
}

// syncNames refreshes the registry name lists now and then every interval.
// A failed source keeps its previous snapshot.
func syncNames(ctx context.Context, log *slog.Logger, dir string, every time.Duration) {
	s := &intel.NameSyncer{Dir: dir, UserAgent: "thureon-worker/" + version}
	for {
		res, err := s.Sync(ctx, intel.DefaultNameSources())
		for _, r := range res {
			log.Info("registry names synced", "ecosystem", r.Ecosystem, "names", r.Names, "previous", r.Previous)
		}
		if err != nil {
			log.Error("registry names sync", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}
