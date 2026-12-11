// Command cigua-worker processes CloudEvents from the bus (Knative Trigger
// subscriber, scaled by KEDA): scan requests for artifacts, run through the
// Scanner plugins in process or, with -scanner-namespace, as sandboxed
// Jobs (B274), and raw scanner output, publishing OCSF findings to K_SINK.
// With -store-dir it also stores the findings and decisions guards publish,
// and serves search over them (GET /v1/findings, /v1/decisions, ...;
// ADR-0028, ADR-0029).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/config"

	"github.com/ayege/cigua/adapters/inbound/events"
	"github.com/ayege/cigua/adapters/inbound/httpapi"
	"github.com/ayege/cigua/adapters/outbound/feedbackfile"
	"github.com/ayege/cigua/adapters/outbound/findingstore"
	"github.com/ayege/cigua/adapters/outbound/intel"
	"github.com/ayege/cigua/adapters/outbound/opa"
	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/adapters/outbound/store"
	"github.com/ayege/cigua/adapters/outbound/sys"
	"github.com/ayege/cigua/adapters/present/ocsf"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/internal/commalist"
	"github.com/ayege/cigua/internal/wiring"
)

var version = "0.0.0-dev"

// product names Cigua in OCSF output.
var product = ocsf.Product{Name: "Cigua", Vendor: "Cigua", Version: version}

func main() {
	addr := flag.String("listen", ":8080", "CloudEvents receiver `ADDR`")
	plugins := flag.String("plugins", "", "plugins `FILE` (Scanner plugins)")
	scannerNS := flag.String("scanner-namespace", os.Getenv("CIGUA_SCANNER_NAMESPACE"), "run the Scanner plugins of -plugins as sandboxed Kubernetes Jobs in this `NAMESPACE` (B274; each an image pinned by digest; targets oci://name@sha256:... or http(s) endpoints); empty: run them in this process")
	scannerSA := flag.String("scanner-service-account", pluginrt.DefaultScannerServiceAccount, "with -scanner-namespace: the service account `NAME` of the scanner pods (no token is mounted)")
	scannerJobs := flag.Int("scanner-max-jobs", 4, "with -scanner-namespace: scanner Jobs that run at once; further scans wait")
	intelDir := flag.String("intel-dir", os.Getenv("CIGUA_INTEL_DIR"), "threat-intel cache `DIR` to keep registry name lists in (shared with the guard, e.g. a volume)")
	names := flag.Bool("sync-names", false, "sync the PyPI and npm name lists into -intel-dir for the hallucinated-package check (CG-CODE-004)")
	advisories := flag.Bool("sync-advisories", false, "sync OSV advisories (vulnerable and malicious packages) for the built-in AI package watchlist into -intel-dir, for the console and posture rules")
	extraPkgs := flag.String("advisory-packages", os.Getenv("CIGUA_ADVISORY_PACKAGES"), "comma-separated `PACKAGES`, each ECOSYSTEM:NAME (PyPI or npm), to sync advisories for besides the watchlist, e.g. packages your MCP servers launch")
	interval := flag.Duration("intel-interval", 24*time.Hour, "how often to sync the name lists and advisories")
	maskEP := flag.String("feedback-mask-endpoint", os.Getenv("CIGUA_FEEDBACK_MASK_ENDPOINT"), "ml-detectors (Presidio) endpoint `HOST:PORT` that also masks names and places in feedback cases (ADR-0035)")
	maskTransport := pluginrt.TransportFlags(flag.CommandLine, "feedback-mask-")
	storeDir := flag.String("store-dir", os.Getenv("CIGUA_STORE_DIR"), "store findings and decisions from the bus in `DIR` and serve search over them")
	retention := flag.Duration("retention", 30*24*time.Hour, "how long findings and decisions are kept")
	allowAnon := flag.Bool("allow-unauthenticated-query-api", false, "serve search without keys on a non-loopback address (not recommended)")
	alertsFile := flag.String("alerts", os.Getenv("CIGUA_ALERTS"), "alert rules `FILE` (ADR-0030; needs -store-dir)")
	viewsFile := flag.String("views-file", os.Getenv("CIGUA_VIEWS_FILE"), "saved views `FILE` added to catalog/views.yaml for queries and alert rules (needs -store-dir; same file as the console's --views-file)")
	alertEvery := flag.Duration("alert-interval", time.Minute, "how often alert rules are evaluated")
	linkBase := flag.String("alert-link-base", os.Getenv("CIGUA_ALERT_LINK_BASE"), "`URL` prefix for links in alerts, e.g. the console's")
	wiring.NameLibraryFlags(flag.CommandLine)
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
	scanners, err := scannerRunner(cfg.OfKind("Scanner"), *scannerNS, *scannerSA, *scannerJobs)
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
	// decisions takes the worker's own scan_failed decisions (B519).
	var decisions ports.DecisionPublisher
	if sink := os.Getenv("K_SINK"); sink != "" {
		ce, err := wiring.SinkPublisher(sink, "cigua/worker", os.Getenv, cat, product)
		if err != nil {
			log.Error("sink", "err", err)
			os.Exit(1)
		}
		pub, decisions = ce, ce
	} else {
		log.Warn("K_SINK is not set: findings are not forwarded")
	}
	rc := &events.Receiver{Catalog: cat, Publisher: pub, IDs: sys.IDGen{}, Log: log}
	mux := http.NewServeMux()
	scanPub := pub
	if *storeDir != "" {
		st, err := findingstore.OpenStore(*storeDir, cat, *retention)
		if err != nil {
			log.Error("store", "err", err)
			os.Exit(1)
		}
		defer func() { _ = st.Close() }()
		rc.Findings, rc.Decisions = st, st
		scanPub = findingstore.TeeFindings{st, pub} // the worker's own scan findings are stored too
		decisions = findingstore.TeeDecisions{st, decisions}
		principals := httpapi.ParsePrincipals("", os.Getenv("CIGUA_APPROVER_KEYS"), os.Getenv("CIGUA_QUERY_KEYS"))
		if err := httpapi.CheckPrincipals(principals); err != nil {
			log.Error("Scan API keys", "err", err)
			os.Exit(1)
		}
		locked := len(principals) == 0 && !httpapi.IsLoopback(*addr) && !*allowAnon
		if locked {
			log.Warn("search is locked: set CIGUA_QUERY_KEYS (or CIGUA_APPROVER_KEYS)")
		}
		views, err := wiring.LoadViews(*viewsFile, cat)
		if err != nil {
			log.Error("views", "err", err)
			os.Exit(1)
		}
		sup, alerts, err := wiring.StoreAlerting(st, *storeDir, *alertsFile, *linkBase, views, cat)
		if err != nil {
			log.Error("alerts", "err", err)
			os.Exit(1)
		}
		if alerts != nil {
			go alerts.Run(ctx, *alertEvery, func(err error) { log.Error("alerts", "err", err) })
		}
		fb := &app.Feedback{Store: &feedbackfile.Store{Path: filepath.Join(*storeDir, "feedback.jsonl")}, Catalog: cat, Clock: sys.Clock{}, IDs: sys.IDGen{}}
		if *maskEP != "" {
			g, err := pluginrt.NewGRPCDetectors(ctx, []pluginrt.PluginSpec{maskTransport(pluginrt.PluginSpec{Name: "mask", Kind: "Detector", Endpoint: *maskEP})})
			if err != nil {
				log.Error("feedback masking detector", "err", err)
				os.Exit(1)
			}
			defer g.Close()
			fb.Masker, fb.MaskDetector = g, "mask"
		}
		api := &httpapi.API{Principals: principals, Locked: locked, Query: &httpapi.QueryAPI{Findings: st.Findings, Decisions: st.Decisions,
			Catalog: cat, Views: views, Product: product, Suppressions: sup, Alerts: alerts, Feedback: fb}}
		mux.Handle("/v1/", api.Handler())
	}
	rc.Scan = &app.ScanArtifact{Scanners: scanners, Policy: pol, Publisher: scanPub, Decisions: decisions, Catalog: cat, Clock: sys.Clock{}, IDs: sys.IDGen{}}
	mux.Handle("/", rc)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	if *names && *intelDir != "" {
		go syncNames(ctx, log, *intelDir, *interval)
	}
	if *advisories && *intelDir != "" {
		extra, err := parsePackages(*extraPkgs)
		if err != nil {
			log.Error("advisory packages", "err", err)
			os.Exit(2)
		}
		go syncAdvisories(ctx, log, *intelDir, append(catalog.AIPackages(), extra...), *interval)
	}
	log.Info("cigua-worker ready", "listen", *addr, "scanners", len(scanners.Scanners()))
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("serve", "err", err)
		os.Exit(1)
	}
}

// scannerRunner runs the Scanner plugins in this process, or as sandboxed
// Jobs in namespace when one is named (B274).
func scannerRunner(specs []pluginrt.PluginSpec, namespace, serviceAccount string, maxJobs int) (ports.ScannerRunner, error) {
	if namespace == "" {
		return pluginrt.NewProcessScanners(specs)
	}
	rc, err := config.GetConfig()
	if err != nil {
		return nil, err
	}
	cl, err := client.New(rc, client.Options{})
	if err != nil {
		return nil, err
	}
	cs, err := kubernetes.NewForConfig(rc)
	if err != nil {
		return nil, err
	}
	j, err := pluginrt.NewJobScanners(cl, pluginrt.ClientsetLogs{Clientset: cs}, namespace, maxJobs, specs)
	if err != nil {
		return nil, err
	}
	j.ServiceAccount = serviceAccount
	return j, nil
}

// parsePackages reads -advisory-packages: comma-separated ECOSYSTEM:NAME
// (PyPI or npm; npm names may carry a @scope/).
func parsePackages(s string) ([]domain.PackageRef, error) {
	var out []domain.PackageRef
	for _, f := range commalist.Split(s) {
		eco, name, ok := strings.Cut(f, ":")
		name = strings.TrimSpace(name)
		switch strings.ToLower(strings.TrimSpace(eco)) {
		case "pypi":
			eco = "PyPI"
		case "npm":
			eco = "npm"
		default:
			ok = false
		}
		if !ok || name == "" {
			return nil, fmt.Errorf("%q: want PyPI:NAME or npm:NAME", f)
		}
		out = append(out, domain.PackageRef{Ecosystem: eco, Name: name})
	}
	return out, nil
}

// syncAdvisories refreshes the OSV advisory cache for the given packages
// (the AI package watchlist plus -advisory-packages) now and then every
// interval. Matching against inventoried versions happens where the cache
// is read (console, posture).
func syncAdvisories(ctx context.Context, log *slog.Logger, dir string, pkgs []domain.PackageRef, every time.Duration) {
	cache := &store.Advisories{Dir: dir}
	sync := &app.SyncIntel{Source: &intel.OSV{BaseURL: intel.DefaultOSVURL, Cache: cache, UserAgent: "cigua-worker/" + version}, Store: cache}
	for {
		sctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		rep, err := sync.Sync(sctx, pkgs)
		cancel()
		if err != nil {
			log.Error("advisory sync", "err", err)
		} else {
			log.Info("advisories synced", "packages", rep.Packages, "advisories", rep.Total, "new", len(rep.New), "updated", len(rep.Updated))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// syncNames refreshes the registry name lists now and then every interval.
// A failed source keeps its previous snapshot.
func syncNames(ctx context.Context, log *slog.Logger, dir string, every time.Duration) {
	s := &intel.NameSyncer{Dir: dir, UserAgent: "cigua-worker/" + version}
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
