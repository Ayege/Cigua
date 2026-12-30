// Command cigua-guard is the runtime guard: Envoy ext_proc server
// (network intercept), Scan API (API intercept) and Prometheus metrics.
package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"google.golang.org/grpc"

	"github.com/ayege/cigua/adapters/inbound/extproc"
	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/adapters/inbound/httpapi"
	"github.com/ayege/cigua/adapters/outbound/credentials"
	"github.com/ayege/cigua/adapters/outbound/sys"
	"github.com/ayege/cigua/adapters/present/ocsf"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/internal/commalist"
	"github.com/ayege/cigua/internal/wiring"
	"github.com/ayege/cigua/sdk/go/pluginserve"
)

var version = "0.0.0-dev"

func main() {
	extprocAddr := flag.String("extproc", ":9002", "Envoy ext_proc gRPC listen `ADDR` (host:port, or unix:/path for a Unix socket); beyond loopback it needs -gateway-id (mTLS) or -insecure-extproc-plaintext")
	httpAddr := flag.String("http", ":8080", "Scan API listen `ADDR`")
	metricsAddr := flag.String("metrics", ":9090", "Prometheus metrics listen `ADDR`")
	config := flag.String("config", "", "`DIR` of SecurityProfile/GatewayPolicy/AgentPolicy YAML")
	plugins := flag.String("plugins", "", "plugins `FILE` (Detector endpoints)")
	profile := flag.String("profile", "", "default profile `NAME`")
	requireAgent := flag.Bool("require-agent-policy", true, "block tool calls from identities that no AgentPolicy covers (applies once any AgentPolicy is loaded)")
	allowAnon := flag.Bool("allow-unauthenticated-scan-api", false, "serve the Scan API without API keys on a non-loopback address (not recommended)")
	noResp := flag.Bool("no-response-inspection", false, "inspect requests only")
	retain := flag.String("retain-blocked-prompts", "", "append blocked prompts to this red-team regression probe `FILE` (opt-in)")
	intelDir := flag.String("intel-dir", os.Getenv("CIGUA_INTEL_DIR"), "threat-intel cache `DIR` for the malicious-package detector (CG-CODE-002); empty: typosquat checks only")
	identityHeader := flag.String("identity-header", "", "`HEADER` with the caller identity when no XFCC (the gateway must overwrite it); read only from the authenticated gateway")
	gatewayIDs := flag.String("gateway-id", "", "SPIFFE `ID` the gateway's client certificate must carry (comma-separated; a trailing * matches any suffix): ext_proc is served with mTLS using -svid-cert/-svid-key, client certificates are verified against -svid-bundle, and only that peer's identity and x-cigua-* headers are read (ADR-0042)")
	insecureExtproc := flag.Bool("insecure-extproc-plaintext", false, "serve ext_proc in plaintext beyond loopback; no peer is trusted, so no request has an identity and zero trust blocks tool calls once an AgentPolicy exists")
	trustGatewayHeaders := flag.Bool("trust-gateway-headers", false, "read x-cigua-route and x-cigua-peer from the authenticated gateway where Envoy sends no xds.route_name or xds.cluster_name attribute (ADR-0043)")
	sessionHeader := flag.String("session-header", "", "trusted `HEADER` with the session id the gateway asserts (a JWT sid it verified; ext_proc only; the gateway must strip it from client input) (ADR-0044)")
	sessionFromConnection := flag.Bool("session-from-connection", false, "take the gateway's downstream connection as the session where no claim or session header gave one (ext_proc only; needs the request attributes connection.id, source.address and source.port from an authenticated gateway). A client starts a new session by reconnecting (ADR-0044)")
	sessionKeys := flag.String("session-keys", os.Getenv("CIGUA_SESSION_KEYS_DIR"), "`DIR` of session keys, one file per key named by its id (a mounted Secret): verifies the session claims SDK hooks sign for AgentPolicies that name sessionKeys (ADR-0044)")
	var policyDirs, policyKeys, credRoutes stringList
	flag.Var(&policyDirs, "policy-dir", "extra Rego directory `DIR`, signed with cigua policy sign (repeatable; reloaded when it changes)")
	flag.Var(&policyKeys, "policy-key", "public key PEM `FILE` trusted to sign -policy-dir bundles (repeatable)")
	allowUnsigned := flag.Bool("allow-unsigned-policy", false, "load a -policy-dir without a verified signature (local development; reported as coverage gap CG-POS-027 and in GET /v1/status)")
	policyState := flag.String("policy-state", os.Getenv("CIGUA_POLICY_STATE"), "`FILE` that keeps the newest signed_at loaded for each -policy-dir, so a restarted guard refuses an older signed bundle as a rollback; keep it where the bundle writer cannot write (empty: the mark lives in memory only, or in the shared state: -state=kubernetes keeps it in the ConfigMap cigua-policy-marks, -flow-store=jetstream in the <bucket>-policy bucket, so a new pod starts from the marks of the others)")
	brokerURL := flag.String("broker", "", "credential broker `URL` (https://cigua-broker:8443); enables upstream credential injection")
	brokerID := flag.String("broker-id", "", "SPIFFE `ID` the broker must present")
	svidCert := flag.String("svid-cert", "", "guard X.509-SVID certificate `FILE` (mTLS to the broker, and ext_proc with -gateway-id)")
	svidKey := flag.String("svid-key", "", "guard X.509-SVID key `FILE`")
	svidBundle := flag.String("svid-bundle", "", "SPIFFE trust bundle `FILE`")
	stateBackend := flag.String("state", "memory", "`BACKEND` that holds approvals, runtime grants and runtime quarantines: memory (one replica) or kubernetes (shared by every replica; needs RBAC)")
	pluginStatus := flag.String("plugin-status", "", "ConfigMap `NAME` in --state-namespace that this guard patches with the detector plugins that answered it (version, ids, directions, when), so the operator's policy review can tell them from plugins that are only configured (B575; needs --state=kubernetes; the ConfigMap must exist, and the guard may only patch it)")
	stateNS := flag.String("state-namespace", os.Getenv("POD_NAMESPACE"), "`NAMESPACE` of the shared state resources (--state=kubernetes)")
	auditDir := flag.String("audit-log", "", "tamper-evident audit log `LOCATION` for approvals, grants and quarantines (Phase 20): a directory, or s3://BUCKET/PREFIX?region=R for S3 Object Lock (one chain per pod; AWS_* credentials)")
	auditKey := flag.String("audit-key", "", "private key PEM `FILE`: sign a checkpoint of the audit log every -audit-checkpoint-every when it has new entries")
	auditEvery := flag.Duration("audit-checkpoint-every", 5*time.Minute, "how often the audit log is checkpointed (with -audit-key)")
	playbookChannels := flag.String("playbook-channels", "", "alert channels `FILE` (ADR-0030 format, channels only; secrets by env name) where ResponsePlaybooks open tickets; without it a ticket action fails and its run says so")
	rekorURL := flag.String("rekor", "", "Rekor `URL`: anchor every audit checkpoint in the transparency log")
	reloadEvery := flag.Duration("reload-interval", 2*time.Second, "how often the config and policy directories are checked for changes")
	storeDir := flag.String("store-dir", os.Getenv("CIGUA_STORE_DIR"), "keep findings and decisions in a local store `DIR` searchable through the Scan API (/v1/findings; single replica or local use; in a cluster the worker stores)")
	decisionLog := flag.String("decision-log", "stdout", "write one JSON line per decision that is not allow (block, redact, flag, approval) to `WHERE`: stdout or off; it names the request, route, rule and reason and never holds prompt text or argument values")
	retention := flag.Duration("retention", 30*24*time.Hour, "how long the local store keeps findings and decisions")
	approvalMaxPending := flag.Int("approval-max-pending", 100, "approvals of one agent that may wait for a decision; a call beyond it is held without a new approval")
	approvalRetention := flag.Duration("approval-retention", 24*time.Hour, "how long a denied, used or expired approval is kept (the decision log keeps the history)")
	flowMaxSessions := flag.Int("flow-max-sessions", 10000, "agent sessions whose information-flow state the flow store keeps (every replica must use the same value with -flow-store=jetstream); when all are live, untrusted content of a new session is blocked")
	flowMaxValues := flag.Int("flow-max-values", 50000, "values kept per agent session and label; past it every argument of a sensitive call counts as tainted")
	planTTL := flag.Duration("plan-ttl", app.DefaultPlanTTL, "how long a task plan lives (with -flow-store=jetstream every replica must use the same value)")
	planMax := flag.Int("plan-max", app.DefaultMaxPlans, "live task plans the plan store keeps (every replica must use the same value with -flow-store=jetstream); when all are live, a new plan is refused")
	planMaxPerAgent := flag.Int("plan-max-per-agent", app.DefaultMaxPlansPerAgent, "live task plans of one agent identity; past it the agent's new plan is refused until one expires")
	var fso flowStoreOptions
	flag.StringVar(&fso.Backend, "flow-store", "memory", "`BACKEND` that holds information-flow state, task plans, A2A bindings, encrypted reasoning items and session features: memory (this replica; one replica, or sessions pinned to replicas) or jetstream (NATS JetStream key-value shared by every replica; NATS server 2.14 or later) (ADR-0041)")
	flag.StringVar(&fso.URL, "flow-store-url", "", "NATS `URL` for -flow-store=jetstream (nats://host:4222, or tls://host:4222)")
	flag.StringVar(&fso.Bucket, "flow-store-bucket", "cigua-flow", "key-value `BUCKET` for flow state; plans use BUCKET-plans, A2A bindings BUCKET-a2a, reasoning items BUCKET-reasoning and session features BUCKET-sessions")
	flag.IntVar(&fso.Replicas, "flow-store-replicas", 3, "JetStream replicas of each bucket (file storage, allow_direct off)")
	flag.StringVar(&fso.CredsDir, "flow-store-creds", "", "`DIR` with nats.creds (NATS user credentials) and, for tls:// with a private CA, ca.crt (a mounted Secret)")
	flag.StringVar(&fso.KeysDir, "flow-store-keys", "", "`DIR` with the deployment's HMAC keys for flow-state keys and hashes: current, and previous while rotating (a mounted Secret; at least 32 bytes each; required with -flow-store=jetstream)")
	flag.Int64Var(&fso.MaxBytes, "flow-store-max-bytes", 0, "size limit of each bucket in bytes; a full bucket refuses new records, which fail closed, except the session bucket, which drops its least recently written records (0: the server's limits)")
	flag.IntVar(&fso.SessionMaxPerAgent, "session-max-per-agent", app.DefaultSessionMaxPerAgent, "live session keys (sessions, conversations, reply links) one agent identity keeps in the session store, and with -flow-store=jetstream apart from them its first-seen session keys (every replica must use the same value); past it the turns of that agent's new sessions get CG-MT-004, which blocks with the profile's default action unless a profile rule for CG-MT-004 says otherwise (callers without an identity, who share one bound, are flagged), so one identity cannot fill the store for the others")
	a2aBind := flag.Bool("a2a-bind", true, "bind A2A contexts and tasks to the identity that first used them and block another identity's use (CG-AG-005)")
	a2aMaxBindings := flag.Int("a2a-max-bindings", 100000, "live A2A context and task bindings the binding store keeps (every replica must use the same value with -flow-store=jetstream); when all are live, an exchange that names a new id is blocked")
	a2aBindingTTL := flag.Duration("a2a-binding-ttl", 24*time.Hour, "how long an A2A binding lives after its owner's last use")
	reasoningBind := flag.Bool("reasoning-bind", true, "bind encrypted reasoning items to the agent, session and model whose reply carried them; a request that carries another is flagged (CG-AG-009; a profile rule for CG-AG-009 with action block blocks it)")
	reasoningMaxItems := flag.Int("reasoning-max-items", app.DefaultReasoningMaxItems, "encrypted reasoning items the reasoning store keeps (every replica must use the same value with -flow-store=jetstream); past it new items are not recorded, so a request that carries them is flagged")
	reasoningMaxPerAgent := flag.Int("reasoning-max-per-agent", app.DefaultReasoningMaxPerAgent, "encrypted reasoning items one agent identity keeps over all its sessions and models (every replica must use the same value with -flow-store=jetstream); past it that agent's new items are not recorded, so one agent cannot fill the store for the others")
	reasoningTTL := flag.Duration("reasoning-ttl", app.DefaultReasoningTTL, "how long an encrypted reasoning item is known after its last use (with -flow-store=jetstream every replica must use the same value)")
	noBuiltins := flag.Bool("no-builtin-detectors", false, "turn off the built-in rules (exfiltration URLs, code safety, agent rules, package names); detection comes from plugins only")
	maxRequest := flag.Int64("max-request-bytes", guard.DefaultMaxRequestBytes, "largest request body inspected, as received or decoded; a larger one is refused with 413 (ext_proc and the Scan API; behind Envoy, its request body buffer limit must be at least as large)")
	flag.Var(&credRoutes, "credential-route", "`ROUTE=AUDIENCE`: inject a broker-minted credential for AUDIENCE on ROUTE (repeatable)")
	shutdown := pluginserve.DrainFlags(flag.CommandLine)
	wiring.NameLibraryFlags(flag.CommandLine)
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	slog.SetDefault(log) // adapters that log without a logger field write JSON too
	// A shared store sizes its buckets by the A2A and reasoning bounds: zero
	// would keep the bindings out of it, in this replica's memory.
	if n := nonPositive(flag.CommandLine, "plan-ttl", "plan-max", "plan-max-per-agent", "max-request-bytes",
		"a2a-binding-ttl", "a2a-max-bindings", "reasoning-ttl", "reasoning-max-items", "reasoning-max-per-agent"); n != "" {
		log.Error("-" + n + " must be positive")
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	shared, sharedStore, err := sharedState(ctx, *stateBackend, *stateNS)
	if err != nil {
		log.Error("shared state", "err", err)
		os.Exit(1)
	}
	fso.MaxSessions, fso.MaxValues, fso.MaxPlans, fso.PlanTTL = *flowMaxSessions, *flowMaxValues, *planMax, *planTTL
	if *a2aBind {
		fso.A2ATTL, fso.MaxA2ABindings = *a2aBindingTTL, *a2aMaxBindings
	}
	if *reasoningBind {
		fso.ReasoningTTL, fso.MaxReasoningItems = *reasoningTTL, *reasoningMaxItems
	}
	flows, closeFlows, err := flowStores(ctx, fso)
	if err != nil {
		log.Error("flow store", "err", err)
		os.Exit(1)
	}
	defer closeFlows()
	if flows != nil {
		log.Info("flow state, plans, A2A bindings and reasoning items are shared through NATS JetStream", "url", fso.URL, "bucket", fso.Bucket, "replicas", fso.Replicas,
			"a2a", flows.A2A != nil, "reasoning", flows.Reasoning != nil)
	}
	// The audit log takes the Scan API's changes and the guard's own
	// quarantine releases by expiry.
	var trail *app.AuditTrail
	var auditor ports.Auditor
	if *auditDir != "" {
		if trail, err = guardAuditTrail(*auditDir, *auditKey, *rekorURL); err != nil {
			log.Error("audit log", "err", err)
			os.Exit(1)
		}
		auditor = trail
	}
	var tickets ports.AlertNotifier
	if *playbookChannels != "" {
		chans, err := wiring.PlaybookChannels(*playbookChannels, os.Getenv)
		if err != nil {
			log.Error("playbook channels", "err", err)
			os.Exit(1)
		}
		tickets = chans
	}
	var decisionLines io.Writer
	switch *decisionLog {
	case "stdout":
		decisionLines = os.Stdout
	case "off":
	default:
		log.Error("-decision-log must be stdout or off", "value", *decisionLog)
		os.Exit(2)
	}
	g, err := wiring.BuildGuard(ctx, wiring.GuardOptions{
		DecisionLines: decisionLines,
		StoreDir:      *storeDir, Retention: *retention,
		ConfigDir: *config, PluginsFile: *plugins, DefaultProfile: *profile,
		PolicyDirs: policyDirs, PolicyTrust: wiring.PolicyTrust{Keys: policyKeys, AllowUnsigned: *allowUnsigned}, PolicyState: *policyState,
		RequireAgentPolicy: *requireAgent, Registry: reg,
		RegressionFile: *retain, Sink: os.Getenv("K_SINK"), Version: version, IntelDir: *intelDir,
		Shared: shared, ApprovalMaxPending: *approvalMaxPending, ApprovalRetention: *approvalRetention,
		NoBuiltinDetectors: *noBuiltins, FlowMaxSessions: *flowMaxSessions, FlowMaxValues: *flowMaxValues,
		NoA2ABinding: !*a2aBind, A2AMaxBindings: *a2aMaxBindings, A2ABindingTTL: *a2aBindingTTL,
		SessionKeysDir:     *sessionKeys,
		NoReasoningBinding: !*reasoningBind, ReasoningMaxItems: *reasoningMaxItems, ReasoningMaxPerAgent: *reasoningMaxPerAgent, ReasoningTTL: *reasoningTTL,
		PlanTTL: *planTTL, PlanMax: *planMax, PlanMaxPerAgent: *planMaxPerAgent, SessionMaxPerAgent: fso.SessionMaxPerAgent,
		FlowStores: flows, Audit: auditor, Tickets: tickets, MaxRequestBytes: *maxRequest, NoResponseInspection: *noResp,
	})
	if err != nil {
		log.Error("build guard", "err", err)
		os.Exit(1)
	}
	defer g.Close()
	if *pluginStatus != "" {
		if sharedStore == nil {
			log.Error("-plugin-status needs --state=kubernetes")
			os.Exit(1)
		}
		go g.PublishPluginStatus(ctx, sharedStore.PluginStatus(*pluginStatus), wiring.PluginStatusEvery)
	}
	if sharedStore != nil {
		go collect(ctx, sharedStore, g.PolicyGrants)
	}
	for _, b := range g.PolicyStatus().Bundles {
		if b.Signed {
			log.Info("policy directory verified", "dir", b.Dir, "signer", b.Signer, "signed_at", b.SignedAt, "files", b.Files)
			if *policyState == "" && shared == nil && flows == nil {
				log.Warn("no -policy-state and no shared state (-state=kubernetes or -flow-store=jetstream): after a restart, or in a new pod, the guard loads an older signed bundle of this directory; key rotation is then the only control (B232, B480)", "dir", b.Dir)
			}
		} else {
			log.Warn("policy directory runs without a verified signature (coverage gap CG-POS-027)", "dir", b.Dir, "why", b.Unsigned)
		}
	}

	if *brokerURL != "" {
		if err := wireBroker(g.Engine, *brokerURL, *brokerID, credentials.TLSFiles{Cert: *svidCert, Key: *svidKey, Bundle: *svidBundle}, credRoutes); err != nil {
			log.Error("credential broker", "err", err)
			os.Exit(1)
		}
		log.Info("upstream credential injection enabled", "broker", *brokerURL, "routes", len(credRoutes))
	}

	principals := httpapi.ParsePrincipals(os.Getenv("CIGUA_API_KEYS"), os.Getenv("CIGUA_APPROVER_KEYS"), os.Getenv("CIGUA_QUERY_KEYS"))
	if err := httpapi.CheckPrincipals(principals); err != nil {
		log.Error("Scan API keys", "err", err)
		os.Exit(1)
	}
	locked := len(principals) == 0 && !httpapi.IsLoopback(*httpAddr) && !*allowAnon
	switch {
	case locked:
		log.Warn("the Scan API is locked: it listens beyond loopback and CIGUA_API_KEYS is empty; /v1 calls are refused until a key is set (health checks still answer)")
	case len(principals) == 0:
		log.Warn("the Scan API is unauthenticated", "listen", *httpAddr)
	}

	lis, grpcOpts, trust, err := extprocListener(extprocOptions{Addr: *extprocAddr, GatewayIDs: commalist.Split(*gatewayIDs),
		TLS: credentials.TLSFiles{Cert: *svidCert, Key: *svidKey, Bundle: *svidBundle}, InsecurePlaintext: *insecureExtproc})
	if err != nil {
		log.Error("listen ext_proc", "err", err)
		os.Exit(1)
	}
	switch {
	case len(trust.GatewayIDs) > 0:
		log.Info("ext_proc uses mTLS; identity and x-cigua-* headers are read only from the gateway", "gateway_id", trust.GatewayIDs)
	case trust.Local:
		log.Info("ext_proc is plaintext on loopback (local mode); a peer on this host is the gateway")
	default:
		log.Warn("ext_proc is plaintext and trusts no peer: every request has no identity, x-cigua-* headers are ignored, and tool calls are blocked once an AgentPolicy exists; set -gateway-id for mTLS (ADR-0042)",
			"identity_header_ignored", *identityHeader != "", "gateway_headers_ignored", *trustGatewayHeaders)
	}
	gs := grpc.NewServer(append(grpcOpts, extproc.ServerOptions(g.Engine)...)...)
	ep := extproc.New(g.Engine, sys.IDGen{})
	ep.InspectResponses = !*noResp
	ep.IdentityHeader = *identityHeader
	ep.Gateway = trust.Gateway
	ep.TrustGatewayHeaders = *trustGatewayHeaders
	ep.SessionHeader = *sessionHeader
	ep.SessionFromConnection = *sessionFromConnection
	extprocv3.RegisterExternalProcessorServer(gs, ep)

	// What only this command knows of the deployment status (ADR-0074):
	// whether a header or the broker is set, never its name or URL.
	deployed := httpapi.DeploymentStatus{
		Extproc:            httpapi.ExtprocStatus{MTLS: len(trust.GatewayIDs) > 0, GatewayIDSet: len(trust.GatewayIDs) > 0, TrustGatewayHeaders: *trustGatewayHeaders},
		Identity:           httpapi.IdentityStatus{IdentityHeaderSet: *identityHeader != "", SessionHeaderSet: *sessionHeader != ""},
		ResponseInspection: !*noResp, BrokerEnabled: *brokerURL != "",
	}
	// The drain starts when ctx ends (shutdown.Serve): /readyz says so.
	api := &httpapi.API{Engine: g.Engine, IDs: sys.IDGen{}, Principals: principals, Locked: locked, Draining: ctx.Done(),
		Status: func() httpapi.DeploymentStatus { return g.Status(deployed) }}
	if g.Store != nil {
		api.Query = &httpapi.QueryAPI{Findings: g.Store.Findings, Decisions: g.Store.Decisions, Catalog: catalog.Default(),
			Views: catalog.Views(), Product: ocsf.Product{Name: "Cigua", Vendor: "Cigua", Version: version}}
	}
	if trail != nil {
		api.Audit = trail.Record
		if trail.Signer != nil {
			go checkpointLoop(ctx, trail, *auditEvery, log)
		}
	}
	apiSrv := &http.Server{Addr: *httpAddr, Handler: api.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	go func() {
		if err := apiSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("scan api", "err", err)
		}
	}()
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	metSrv := &http.Server{Addr: *metricsAddr, Handler: mux, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	go func() { _ = metSrv.ListenAndServe() }()
	// ext_proc and the gRPC health service; on SIGTERM all three servers
	// drain together.
	served := make(chan struct{})
	go func() {
		defer close(served)
		if err := shutdown.Serve(ctx, gs, lis, apiSrv, metSrv); err != nil {
			log.Error("ext_proc", "err", err)
		}
	}()

	// Hot reload: the operator renders CRDs into the ConfigMap mounted at
	// --config, and signed policy bundles into the one at --policy-dir.
	if *config != "" || len(policyDirs) > 0 {
		go func() {
			t := time.NewTicker(*reloadEvery)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if changed, err := g.Reload(); err != nil {
						log.Error("config reload rejected; keeping previous configuration", "err", err)
					} else if changed {
						log.Info("configuration reloaded", "profiles", len(g.Current().Profiles), "agent_policies", len(g.Current().AgentPolicies))
						warnConfig(log, g.Current())
					}
					if changed, err := g.ReloadPolicy(); err != nil {
						log.Error("policy reload rejected; keeping the policy bundles in effect", "reason", g.PolicyStatus().LastReason, "err", err)
					} else if changed {
						for _, b := range g.PolicyStatus().Bundles {
							log.Info("policy directory reloaded", "dir", b.Dir, "signed", b.Signed, "signer", b.Signer, "signed_at", b.SignedAt, "unsigned", b.Unsigned)
						}
					}
				}
			}
		}()
	}
	warnConfig(log, g.Bundle)
	log.Info("cigua-guard ready", "extproc", *extprocAddr, "scan_api", *httpAddr, "metrics", *metricsAddr,
		"detectors", len(g.Detectors.Detectors()), "profiles", len(g.Bundle.Profiles), "agent_policies", len(g.Bundle.AgentPolicies))
	<-ctx.Done()
	stop() // a second signal ends the process at once
	log.Info("cigua-guard shutting down: not serving; answering calls for the drain delay, then draining for up to the grace period",
		"drain_delay", shutdown.Delay.String(), "grace", shutdown.Grace.String())
	<-served
}

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

// warnConfig logs each warning of a loaded configuration (a deprecated
// field it sets). Warnings never stop a load.
func warnConfig(log *slog.Logger, b *v1alpha1.Bundle) {
	for _, w := range b.Warnings {
		log.Warn("configuration uses a deprecated field", "warning", w)
	}
}

// nonPositive returns the first of the named int, int64 or duration flags
// of fs whose value is zero or negative, or "" when all are positive.
func nonPositive(fs *flag.FlagSet, names ...string) string {
	for _, n := range names {
		f := fs.Lookup(n)
		if f == nil {
			panic("nonPositive: no flag -" + n)
		}
		var v int64
		switch x := f.Value.(flag.Getter).Get().(type) {
		case int:
			v = int64(x)
		case int64:
			v = x
		case time.Duration:
			v = int64(x)
		default:
			panic("nonPositive: -" + n + " is not an int, int64 or duration flag")
		}
		if v <= 0 {
			return n
		}
	}
	return ""
}
