// Package wiring builds runtime components from configuration. It is the
// shared composition root for cmd/cigua, cmd/cigua-guard and
// cmd/cigua-worker.
package wiring

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/ayege/cigua/adapters/inbound/guard"
	"github.com/ayege/cigua/adapters/outbound/events"
	"github.com/ayege/cigua/adapters/outbound/findingstore"
	"github.com/ayege/cigua/adapters/outbound/flowstore"
	"github.com/ayege/cigua/adapters/outbound/intel"
	"github.com/ayege/cigua/adapters/outbound/opa"
	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/adapters/outbound/sessionstore"
	"github.com/ayege/cigua/adapters/outbound/store"
	"github.com/ayege/cigua/adapters/outbound/sys"
	"github.com/ayege/cigua/adapters/present/ocsf"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/plugins/agent-config-scanner/rules"
)

// GuardOptions configure the runtime guard.
type GuardOptions struct {
	ConfigDir   string // SecurityProfile, GatewayPolicy, AgentPolicy YAML
	PluginsFile string // Detector and Extractor plugins
	// PolicyDirs are policy directories loaded next to the embedded bundle,
	// each verified under PolicyTrust before it compiles (ADR-0045), and
	// reloaded by ReloadPolicy.
	PolicyDirs  []string
	PolicyTrust PolicyTrust
	// PolicyState is a file that keeps the newest signed_at loaded for each
	// policy directory, so a restarted guard refuses an older, validly
	// signed bundle as a rollback (ADR-0045). Empty: the mark lives
	// in process memory only.
	PolicyState        string
	DefaultProfile     string // profile name used when no GatewayPolicy matches
	RequireAgentPolicy bool
	Registry           prometheus.Registerer
	// RegressionFile, when set, retains blocked prompts as red-team regression
	// probes (opt-in: stores attack payloads).
	RegressionFile string
	// Sink publishes findings as CloudEvents (Knative Broker, SIEM endpoint),
	// with the headers SinkHeadersEnv names (SinkPublisher).
	Sink string
	// DecisionLines, when set, gets one JSON line for every decision that is
	// not allow (events.DecisionLines), beside Sink and StoreDir.
	DecisionLines io.Writer
	// Getenv resolves the sink's header and CA variables (nil: os.Getenv).
	Getenv  func(string) string
	Version string
	// IntelDir is the threat-intel cache (`cigua intel sync`) used by the
	// built-in package detector (CG-CODE-002). Empty: typosquat checks only.
	IntelDir string
	// Shared, when set, replaces process memory for approvals, runtime grants
	// and runtime quarantines with stores every guard replica shares
	// (cigua-guard --state=kubernetes; ADR-0027).
	Shared *SharedState
	// ScorecardDir holds Bench scorecards; verdicts then carry each fired
	// detector's measured recall and FPR (ADR-0018). Empty: the first of
	// $CIGUA_SCORECARDS, bench/scorecards, /usr/share/cigua/scorecards
	// that exists (ScorecardDir).
	ScorecardDir string
	// PluginIndex is the plugin index that says which plugins Cigua admits
	// (ADR-0079): the others are labelled bring your own, and a profile
	// with spec.detectors.source: admitted sends them no traffic. Empty:
	// PluginIndexPath's lookup; none found: no plugin counts as admitted.
	PluginIndex string
	// NoBuiltinDetectors disables the built-in rules (CG-EXF-001,
	// CG-CODE-001..004, CG-AG-006, CG-SPL-001).
	NoBuiltinDetectors bool
	// StoreDir keeps findings and decisions in a local store the Scan API
	// can search (ADR-0028), for single-replica and local use. In a cluster
	// the guard publishes to Sink and the worker stores.
	StoreDir string
	// Retention bounds the local store (default 30 days).
	Retention time.Duration
	// OwnPorts are the ports this process serves approvals on
	// (app.DecideToolCall.OwnPorts).
	OwnPorts []string
	// ApprovalMaxPending caps the approvals of one agent that wait for a
	// decision (default 100); ApprovalRetention is how long a finished
	// approval is kept (default 24h).
	ApprovalMaxPending int
	ApprovalRetention  time.Duration
	// FlowMaxSessions bounds the agent sessions whose flow state the
	// replica keeps (default 10000; a store full of live sessions refuses
	// untrusted content of a new one, which is then blocked);
	// FlowMaxValues the values per session and label (default 50000; past
	// it every argument counts as tainted).
	FlowMaxSessions, FlowMaxValues int
	// NoA2ABinding turns off the binding of A2A contexts and tasks to the
	// identity that first used them (ADR-0048; on by default).
	// A2AMaxBindings bounds the live bindings (default 100000; a store full
	// of live bindings blocks an exchange that names a new id; a shared
	// store must be opened with the same bound and TTL);
	// A2ABindingTTL is how long a binding lives after its owner's last use
	// (default 24h).
	NoA2ABinding   bool
	A2AMaxBindings int
	A2ABindingTTL  time.Duration
	// SessionKeysDir holds the session keys AgentPolicies name in
	// sessionKeys (LoadSessionKeys, ADR-0044): one file per key, as a
	// mounted Secret. Empty: no keys, so a claim for a policy that names
	// keys is refused.
	SessionKeysDir string
	// NoReasoningBinding turns off the binding of encrypted reasoning items
	// to the agent, session and model whose reply carried them
	// (ADR-0049; on by default). ReasoningMaxItems bounds the live item
	// hashes (default 200000; past it new items are not recorded, so a
	// request that carries them is flagged); ReasoningMaxPerAgent bounds one
	// agent identity over all its sessions and models (default 20000);
	// ReasoningTTL is how long an item is known after its last use (default
	// 24h). A shared reasoning store must be opened with the same TTL and
	// bounds.
	NoReasoningBinding   bool
	ReasoningMaxItems    int
	ReasoningMaxPerAgent int
	ReasoningTTL         time.Duration
	// Audit is the Phase 20 audit log the Scan API writes; quarantine
	// releases by expiry and response playbook actions are recorded in it
	// too (Phase 18.6). Nil: none.
	Audit ports.Auditor
	// Tickets delivers the tickets of ResponsePlaybooks to alert channels
	// (cigua-guard -playbook-channels, ADR-0030). Nil: a ticket action
	// fails, and the run says so.
	Tickets ports.AlertNotifier
	// PlanTTL is how long a task plan lives (default app.DefaultPlanTTL).
	// PlanMax bounds the live plans (default app.DefaultMaxPlans; a
	// registry full of live plans refuses a new one, no live plan is
	// evicted) and PlanMaxPerAgent those of one agent identity (default
	// app.DefaultMaxPlansPerAgent). A shared plan store must be opened
	// with the same TTL and PlanMax.
	PlanTTL                  time.Duration
	PlanMax, PlanMaxPerAgent int
	// SessionMaxPerAgent bounds the live session keys of one agent identity
	// in the memory session store (default app.DefaultSessionMaxPerAgent);
	// a shared session store is opened with the same bound.
	SessionMaxPerAgent int
	// FlowStores, when set, replaces process memory for flow state, plans,
	// session features and (when it has them) A2A bindings and reasoning
	// items with stores every replica shares (cigua-guard
	// -flow-store=jetstream, ADR-0041). Those stores key the value hashes
	// with the deployment's key, so the core hashes without a key of its
	// own.
	FlowStores *FlowStores
	// NoResponseInspection says that the adapter in front of the guard passes
	// replies unread, tool calls in them included: a finding in untrusted
	// content then blocks, since no held call could stop it (ADR-0088).
	NoResponseInspection bool
	// MaxRequestBytes is the largest request the guard inspects, as
	// received or decoded (default guard.DefaultMaxRequestBytes).
	MaxRequestBytes int64
}

// quarantineHold logs the start and the end of the cold-start hold and sets
// its gauge.
func quarantineHold(metrics *guard.Metrics, held bool) {
	v := 0.0
	if held {
		v = 1
		slog.Warn("the quarantine store has not been read yet: the traffic of every agent identity is held until it is")
	} else {
		slog.Info("the quarantine store was read: agent traffic is no longer held")
	}
	if metrics != nil {
		metrics.QuarantineHold.Set(v)
	}
}

// SharedState is guard state shared across replicas. Nil fields fall back
// to process memory.
type SharedState struct {
	Approvals   ports.ApprovalStore
	Quarantines ports.QuarantineStore
	Grants      ports.GrantStore
	// PolicyMarks keeps the policy rollback marks every guard shares;
	// nil: each pod's own.
	PolicyMarks ports.PolicyMarkStore
	// Namespace is the one the stores read and write (--state-namespace).
	// Quarantines reads its AgentQuarantines live, so the rendered copies
	// from it are not merged; those from the other policy namespaces come
	// from the rendered config.
	Namespace string
}

// FlowStores are flow-state, plan, session, A2A binding and reasoning item
// stores shared across replicas (ADR-0041, ADR-0036). A nil Sessions, A2A,
// Reasoning or Playbooks keeps those in process memory. Seen, when set, makes the metrics
// count a session once across replicas; nil counts per replica.
type FlowStores struct {
	Provenance ports.ProvenanceStore
	Plans      ports.PlanStore
	Sessions   ports.SessionStore
	A2A        ports.A2ABindingStore
	Reasoning  ports.ReasoningItemStore
	Seen       ports.SessionSeenStore
	// Playbooks keeps the rate limit of response playbooks; nil keeps
	// it in this replica.
	Playbooks ports.PlaybookRunStore
	// PolicyMarks keeps the policy rollback marks every guard shares;
	// nil: each pod's own.
	PolicyMarks ports.PolicyMarkStore
}

// FlowTTL is how long a provenance label lives after its last content; a
// shared store sizes its flow bucket by it (and its plan bucket by
// GuardOptions.PlanTTL).
const FlowTTL = 30 * time.Minute

// SessionSeenTTL is how long a session counts as seen in a shared store: one
// seen again after it counts again in cigua_tool_call_sessions_total.
const SessionSeenTTL = 24 * time.Hour

// Guard is a built runtime guard.
type Guard struct {
	Engine    *guard.Engine
	Inspect   *app.InspectContent
	ToolCalls *app.DecideToolCall
	Bundle    *v1alpha1.Bundle // as loaded at startup; see Current() after reloads
	Detectors ports.DetectorRunner
	Close     func()
	// Store is the local findings and decisions store, when StoreDir is set.
	Store  *findingstore.Store
	opts   GuardOptions
	snap   atomic.Pointer[snapshot]
	policy *policySlot
	// targets are the quality targets `detector: auto` rates detectors by.
	targets domain.QualityTargets
	// plugins are the detector plugins, which describe themselves in the
	// background (WaitReady).
	plugins *pluginrt.GRPCDetectors
	// chosen reports what `detector: auto` chose.
	chosen *selectionReport
	// deployed is what Status reports that does not change after the
	// start: how the plugins are reached and whether session keys loaded
	// (ADR-0074).
	deployed deployedFacts
}

// WaitReady waits until every detector plugin has described itself, for at
// most within or until ctx ends; the error names the plugins still waiting.
// The plugin runtime connects in the background, so a caller that scores
// the first requests (a benchmark, a test) waits here first.
func (g *Guard) WaitReady(ctx context.Context, within time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, within)
	defer cancel()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		waiting := g.plugins.Waiting()
		if len(waiting) == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("detector plugins not ready after %s: %s", within, strings.Join(waiting, ", "))
		case <-tick.C:
		}
	}
}

// snapshot is the hot-reloadable part of the configuration.
type snapshot struct {
	def          domain.Profile
	routeProfile map[string]domain.Profile
	policies     []domain.AgentPolicy
	budget       map[string]int // route -> tokens per minute
	requests     map[string]int // route -> requests per minute
	prices       map[string]guard.Price
	bundle       *v1alpha1.Bundle
	fingerprint  string
	// cards are the Bench scorecards read with this configuration: a reload
	// reads them again.
	cards []domain.Scorecard
	// reloaded is set on a snapshot a reload loaded, not the first.
	reloaded bool
	// sel is what `detector: auto` resolved to in def and routeProfile, for
	// the detectors that ran when it was resolved. Those profiles
	// keep `auto` as loaded.
	sel atomic.Pointer[selection]
	// Phase 17: per-route MCP authorization and credential audience, and
	// CRD-backed quarantines.
	mcpAuth     map[string]*guard.MCPAuthPolicy
	credAud     map[string]string
	quarantines []domain.Quarantine
	// playbooks are the ResponsePlaybooks (Phase 18.6).
	playbooks []domain.Playbook
	// protocols are the protocols each route is configured for
	// (domain.GatewayRoute.Carries), for guard.Route.Protocols.
	protocols map[string][]domain.Protocol
}

// selection is `detector: auto` resolved in the profiles of one snapshot,
// against the scorecards of the snapshot and the detectors that answered
// Describe by generation gen of the plugin runtime.
type selection struct {
	gen    uint64
	def    domain.Profile
	routes map[string]domain.Profile
}

// resolve resolves `detector: auto` in every profile of the snapshot.
func (sn *snapshot) resolve(gen uint64, resolve func(domain.Profile) domain.Profile) *selection {
	s := &selection{gen: gen, def: resolve(sn.def), routes: make(map[string]domain.Profile, len(sn.routeProfile))}
	for route, p := range sn.routeProfile {
		s.routes[route] = resolve(p)
	}
	return s
}

// selection returns the choices of `detector: auto` for sn: resolved when
// sn loads and again when a plugin has described itself since, because a
// plugin that answers Describe after start can be the better detector for
// an id, or the only one. Callers take it once per call, with the snapshot
// it is for, so one request never mixes two.
func (g *Guard) selection(sn *snapshot) *selection {
	gen := g.plugins.Generation() // before the refs: an answer in between shows as a newer generation next time
	if s := sn.sel.Load(); s != nil && s.gen == gen {
		return s
	}
	why := whyChange
	switch {
	case sn.sel.Load() == nil && sn.reloaded:
		why = whyReload
	case sn.sel.Load() == nil:
		why = whyLoad
	}
	sources := app.DetectorSources(g.Detectors.Detectors())
	s := sn.resolve(gen, func(p domain.Profile) domain.Profile {
		return app.SelectDetectors(app.CoverageInput{Catalog: g.Inspect.Catalog, Profile: p, Sources: sources,
			Scorecards: sn.cards, Targets: g.targets})
	})
	sn.sel.Store(s) // concurrent callers compute the same choice; the last store stands
	g.chosen.report(sn, s, why, func() bool { return g.snap.Load() == sn })
	return s
}

// route is what the snapshot says about route: its profile, or the default
// one, as sel resolved `detector: auto`, and its GatewayPolicy's protocols,
// MCP authorization and credential audience, from one configuration.
func (sn *snapshot) route(sel *selection, route string) guard.Route {
	p, ok := sel.routes[route]
	if !ok {
		p = sel.def
	}
	return guard.Route{Profile: p, Protocols: sn.protocols[route], MCPAuth: sn.mcpAuth[route],
		Credential: guard.CredentialRoute{Audience: sn.credAud[route]}}
}

// Reload re-reads the config directory; on error the previous configuration
// stays active. It returns true when the configuration changed.
func (g *Guard) Reload() (bool, error) {
	fp, err := snapshotFingerprint(g.opts)
	if err != nil {
		return false, err
	}
	if cur := g.snap.Load(); cur != nil && cur.fingerprint == fp {
		return false, nil
	}
	sn, err := loadSnapshot(g.opts)
	if err != nil {
		return false, err
	}
	sn.fingerprint = fp
	sn.reloaded = true
	g.snap.Store(sn)
	g.selection(sn) // resolve `detector: auto` now, and say what it chose
	g.Engine.Budget.SetLimits(sn.budget)
	g.Engine.Requests.SetLimits(sn.requests)
	g.injectionNotes(sn)
	return true, nil
}

// snapshotFingerprint is the fingerprint of everything a snapshot is loaded
// from: the configuration directory and the Bench scorecards, which
// `detector: auto` is resolved against.
func snapshotFingerprint(o GuardOptions) (string, error) {
	fp, err := fingerprint(o.ConfigDir)
	if err != nil {
		return "", err
	}
	cards, err := fingerprint(ScorecardDir(o.ScorecardDir))
	if err != nil {
		cards = "unreadable" // the scorecards read as none (loadSnapshot); a change shows when they read again
	}
	return fp + "|" + cards, nil
}

// fingerprint hashes file names, sizes and mtimes (ConfigMap updates swap a symlink).
func fingerprint(dir string) (string, error) {
	if dir == "" {
		return "", nil
	}
	h := sha256.New()
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Stat(p) // follow ConfigMap ..data symlinks
		if err != nil || info.IsDir() {
			return nil
		}
		fmt.Fprintf(h, "%s|%d|%d\n", p, info.Size(), info.ModTime().UnixNano())
		return nil
	})
	return hex.EncodeToString(h.Sum(nil)), err
}

// loadScorecards reads the Bench scorecards of the guard; unreadable ones
// are as none: nothing is measured, and `detector: auto` stays auto. That is
// logged, since one bad file drops every scorecard.
func loadScorecards(o GuardOptions) []domain.Scorecard {
	dir := ScorecardDir(o.ScorecardDir)
	if dir == "" {
		return nil
	}
	cards, err := (store.Scorecards{Dir: dir}).List(context.Background()) // a local directory
	if err != nil {
		slog.Warn("the Bench scorecards cannot be read: nothing is measured, and detector: auto stays auto (every detector counts)", "dir", dir, "err", err)
		return nil
	}
	return cards
}

func loadSnapshot(o GuardOptions) (*snapshot, error) {
	b, err := v1alpha1.LoadDir(o.ConfigDir)
	if err != nil {
		return nil, err
	}
	// Each object is checked as ConfigChecks checks it, which the operator
	// runs before rendering.
	profiles := map[string]domain.Profile{}
	for name, p := range b.Profiles {
		dp, err := profileOf(p)
		if err != nil {
			return nil, err
		}
		profiles[name] = dp
	}
	sn := &snapshot{def: domain.DefaultProfile(), routeProfile: map[string]domain.Profile{}, budget: map[string]int{}, requests: map[string]int{},
		cards:  loadScorecards(o),
		prices: map[string]guard.Price{}, bundle: b, mcpAuth: map[string]*guard.MCPAuthPolicy{}, credAud: map[string]string{},
		protocols: map[string][]domain.Protocol{}}
	for _, q := range b.Quarantines {
		e, err := quarantineOf(q)
		if err != nil {
			return nil, err
		}
		if sh := o.Shared; sh != nil && sh.Quarantines != nil && q.Namespace == sh.Namespace {
			continue // read live from the shared store
		}
		sn.quarantines = append(sn.quarantines, e)
	}
	for _, rp := range b.Playbooks {
		p, err := playbookOf(rp)
		if err != nil {
			return nil, err
		}
		sn.playbooks = append(sn.playbooks, p)
	}
	if o.DefaultProfile != "" {
		p, ok := profiles[o.DefaultProfile]
		if !ok {
			return nil, fmt.Errorf("default profile %q not found in %s", o.DefaultProfile, o.ConfigDir)
		}
		sn.def = p
	} else if p, ok := profiles["default"]; ok {
		sn.def = p
	}
	for _, gp := range b.GatewayPolicies {
		if err := profileRef(gp, func(name string) bool { _, ok := profiles[name]; return ok }); err != nil {
			return nil, err
		}
		pol, err := mcpAuthOf(gp)
		if err != nil {
			return nil, err
		}
		var protocols []domain.Protocol
		route := gp.ToDomain()
		for _, p := range domain.Protocols() {
			if route.Carries(p) {
				protocols = append(protocols, p)
			}
		}
		for _, key := range routeKeys(gp) {
			if gp.Spec.TokensPerMinute > 0 {
				sn.budget[key] = gp.Spec.TokensPerMinute
			}
			if gp.Spec.RequestsPerMinute > 0 {
				sn.requests[key] = gp.Spec.RequestsPerMinute
			}
			if p, ok := profiles[gp.Spec.Profile]; ok {
				sn.routeProfile[key] = p
			}
			if pol != nil {
				sn.mcpAuth[key] = pol
			}
			if gp.Spec.CredentialAudience != "" {
				sn.credAud[key] = gp.Spec.CredentialAudience
			}
			if len(protocols) > 0 {
				sn.protocols[key] = protocols
			}
		}
		for _, pr := range gp.Spec.Providers {
			if price := priceOf(pr); pr.Name != "" && (price.In > 0 || price.Out > 0) {
				sn.prices[pr.Name] = price
			}
		}
	}
	for _, ap := range b.AgentPolicies {
		dp, err := agentPolicyOf(ap)
		if err != nil {
			return nil, err
		}
		sn.policies = append(sn.policies, dp)
	}
	return sn, nil
}

// priceOf is a provider's prices. One that no cost can be added with is as
// unset: a cost counter cannot go down.
func priceOf(pr v1alpha1.Provider) guard.Price {
	usd := func(s string) *float64 {
		v, err := strconv.ParseFloat(s, 64)
		if err != nil || !(v >= 0) || math.IsInf(v, 0) {
			return nil
		}
		return &v
	}
	p := guard.Price{CacheRead: usd(pr.CostPer1KCacheRead), CacheWrite: usd(pr.CostPer1KCacheWrite)}
	if in := usd(pr.CostPer1KInput); in != nil {
		p.In = *in
	}
	if out := usd(pr.CostPer1KOutput); out != nil {
		p.Out = *out
	}
	return p
}

// routeKeys are the routes a GatewayPolicy applies to. The ext_proc server
// keys an Envoy Gateway route by "<ns>/<name>" of its HTTPRoute (from
// xds.route_name, ADR-0043), and a targetRef names an HTTPRoute in the
// policy's own namespace, as Gateway API policy attachment does: a policy
// in a namespace also takes "<ns>/<targetRef>". The bare targetRef stays
// for a standalone Envoy route name and for the Scan API's route field; a
// targetRef that already holds a "/" is used as it is.
func routeKeys(gp *v1alpha1.GatewayPolicy) []string {
	ref := gp.Spec.TargetRef
	if gp.Namespace == "" || strings.Contains(ref, "/") {
		return []string{ref}
	}
	return []string{ref, gp.Namespace + "/" + ref}
}

// BuildGuard wires the guard engine from configuration.
func BuildGuard(ctx context.Context, o GuardOptions) (*Guard, error) {
	// The fingerprint is taken before the files are read, as in Reload.
	fp, err := snapshotFingerprint(o)
	if err != nil {
		return nil, err
	}
	sn, err := loadSnapshot(o)
	if err != nil {
		return nil, err
	}
	sn.fingerprint = fp
	cfg, _, err := pluginrt.ResolveConfig(o.PluginsFile)
	if err != nil {
		return nil, err
	}
	index, err := readIndex(PluginIndexPath(o.PluginIndex))
	if err != nil {
		return nil, err
	}
	pluginrt.MarkAdmission(&cfg, index)
	dets, err := pluginrt.NewGRPCDetectors(ctx, cfg.OfKind("Detector"))
	if err != nil {
		return nil, err
	}
	exts, err := pluginrt.NewGRPCExtractors(ctx, cfg.OfKind("Extractor"))
	if err != nil {
		dets.Close()
		return nil, err
	}
	closeAll := func() { dets.Close(); exts.Close() }
	pol, err := newPolicySlot(o)
	if err != nil {
		closeAll()
		return nil, err
	}
	cat := catalog.Default()
	var runner ports.DetectorRunner = dets
	if !o.NoBuiltinDetectors {
		runner = app.NewMultiDetectors(dets, BuiltinDetectors(o.IntelDir))
	}
	// Session assessment (ADR-0036) runs only for profiles that set
	// spec.session. Its state is in this replica's memory, or in the shared
	// flow store.
	var sessionStore ports.SessionStore = &sessionstore.Memory{MaxPerAgent: o.SessionMaxPerAgent}
	if o.FlowStores != nil && o.FlowStores.Sessions != nil {
		sessionStore = o.FlowStores.Sessions
	}
	inspect := &app.InspectContent{Detectors: runner, Policy: pol, Catalog: cat, Clock: sys.Clock{}, IDs: sys.IDGen{},
		Sessions: &app.AssessSession{Store: sessionStore, Catalog: cat, Clock: sys.Clock{}}}
	targets := catalog.Targets()
	// `detector: auto` is resolved against the detectors that run and the
	// scorecards of the snapshot in force (Guard.selection), and
	// verdicts carry the measured quality from the same scorecards.
	refOf := func(name string) ports.DetectorRef {
		for _, r := range runner.Detectors() {
			if r.Name == name {
				return r
			}
		}
		return ports.DetectorRef{}
	}
	versionOf := func(name string) string { return refOf(name).Version }
	notAdmitted := func(name string) string { return refOf(name).NotAdmitted }
	var current func() *snapshot
	inspect.Quality = func(detector string, id domain.DetectionID) (domain.DetectorQuality, bool) {
		cards := current().cards
		if len(cards) == 0 {
			return domain.DetectorQuality{}, false
		}
		return (&app.QualityIndex{Catalog: cat, Scorecards: cards, Targets: targets, Versions: versionOf, NotAdmitted: notAdmitted}).Quality(detector, id)
	}
	pubs, err := publishers(o, cat)
	if err != nil {
		closeAll()
		return nil, err
	}
	closeAll = withStoreClose(closeAll, pubs.store)
	// Let running shadow evaluations (ADR-0035) finish before plugins and the store close.
	closeConns := closeAll
	closeAll = func() { inspect.WaitShadow(); closeConns() }
	inspect.Publisher = pubs.findings
	decisions := &app.DecisionLog{Publisher: pubs.decisions, Clock: sys.Clock{}, IDs: sys.IDGen{}}
	inspect.Decisions = decisions
	// One tracker: every inspection records values into it (InspectContent),
	// and tool-call decisions read it (ADR-0016). Flow state and plans live
	// behind ports (ADR-0040): in this replica's memory, with hashes keyed
	// by a secret drawn at start so they mean nothing outside the process,
	// or in shared stores that key them with the deployment's key (ADR-0041).
	flowKey, err := sys.RandomKey(32)
	if err != nil {
		closeAll()
		return nil, err
	}
	var prov ports.ProvenanceStore = &flowstore.Provenance{MaxSessions: o.FlowMaxSessions, MaxValues: o.FlowMaxValues}
	var plans ports.PlanStore = &flowstore.Plans{}
	if fs := o.FlowStores; fs != nil {
		prov, plans, flowKey = fs.Provenance, fs.Plans, nil
	}
	inspect.Flow = &app.ProvenanceTracker{Store: prov, Clock: sys.Clock{}, Key: flowKey, TTL: FlowTTL}
	tools := &app.DecideToolCall{Policy: pol, Inspect: inspect,
		Plans: &app.PlanRegistry{Store: plans, Clock: sys.Clock{}, Decisions: decisions,
			TTL: o.PlanTTL, MaxPlans: o.PlanMax, MaxPlansPerAgent: o.PlanMaxPerAgent},
		Flow: inspect.Flow, Grants: &app.GrantLedger{Clock: sys.Clock{}, IDs: sys.IDGen{}, Decisions: decisions},
		Decisions: decisions, OwnPorts: o.OwnPorts}
	var approvals ports.ApprovalStore = &store.MemoryApprovals{}
	quarantines := &app.Quarantines{Clock: sys.Clock{}, Decisions: decisions, Audit: o.Audit}
	// Record the releases still queued before the publishers close: in memory
	// mode they would be lost. The wait is capped so a slow store cannot
	// hold shutdown; a store entry stays and another replica or the next start
	// expires it.
	closePubs := closeAll
	closeAll = func() { waitAtMost(quarantines.Wait, quarantineDrainLimit); closePubs() }
	// Response playbooks (Phase 18.6) quarantine through the same kill
	// switch; their running actions finish before it drains.
	// Their rate limit is this replica's memory, or the shared store's.
	var playbookRuns ports.PlaybookRunStore = &flowstore.PlaybookRuns{}
	if fs := o.FlowStores; fs != nil && fs.Playbooks != nil {
		playbookRuns = fs.Playbooks
	}
	playbooks := &app.Playbooks{Quarantines: quarantines, Tickets: o.Tickets, Decisions: decisions, Audit: o.Audit, Clock: sys.Clock{}, Runs: playbookRuns}
	inspect.Playbooks = playbooks
	drainQuarantines := closeAll
	closeAll = func() { waitAtMost(playbooks.Wait, quarantineDrainLimit); drainQuarantines() }
	if sh := o.Shared; sh != nil {
		if sh.Approvals != nil {
			approvals = sh.Approvals
		}
		quarantines.Store = sh.Quarantines
		tools.Grants.Store = sh.Grants
	}
	tools.Approvals = &app.ApproveToolCalls{Store: approvals, Clock: sys.Clock{}, IDs: sys.IDGen{}, Decisions: decisions,
		MaxPending: o.ApprovalMaxPending, Retention: o.ApprovalRetention}
	// Session ids come from a source the agent does not control (ADR-0044).
	sessions := &app.SessionIdentity{Clock: sys.Clock{}}
	if o.SessionKeysDir != "" {
		if sessions.Keys, err = LoadSessionKeys(o.SessionKeysDir); err != nil {
			closeAll()
			return nil, err
		}
	}
	// A2A contexts and tasks are bound to the identity that first used
	// them, in this replica's memory or the shared store
	// (ADR-0048).
	var a2a *app.A2ABindings
	if !o.NoA2ABinding {
		var bindings ports.A2ABindingStore = &flowstore.A2ABindings{}
		if fs := o.FlowStores; fs != nil && fs.A2A != nil {
			bindings = fs.A2A
		}
		a2a = &app.A2ABindings{Store: bindings, Clock: sys.Clock{}, TTL: o.A2ABindingTTL, MaxBindings: o.A2AMaxBindings, Decisions: decisions}
	}
	// Encrypted reasoning items are bound to the agent, session and model
	// whose reply carried them (ADR-0049): in this replica's memory
	// under a key drawn at start, or in the shared store, which keys the
	// hashes with the deployment's key.
	var reasoning *app.ReasoningBindings
	if !o.NoReasoningBinding {
		var items ports.ReasoningItemStore = &flowstore.ReasoningItems{}
		var key []byte
		if fs := o.FlowStores; fs != nil && fs.Reasoning != nil {
			items = fs.Reasoning
		} else if key, err = sys.RandomKey(32); err != nil {
			closeAll()
			return nil, err
		}
		reasoning = &app.ReasoningBindings{Store: items, Clock: sys.Clock{}, Key: key,
			TTL: o.ReasoningTTL, MaxItems: o.ReasoningMaxItems, MaxPerAgent: o.ReasoningMaxPerAgent}
	}
	var metrics *guard.Metrics
	if o.Registry != nil {
		metrics = guard.NewMetrics(o.Registry)
		inspect.ShadowObserver = func(detector, outcome string) { metrics.Shadow.WithLabelValues(detector, outcome).Inc() }
		tools.Approvals.OnStoreError = func(op string) { metrics.ApprovalStoreErrors.WithLabelValues(op).Inc() }
		tools.Approvals.OnRequested, tools.Approvals.OnDecided = metrics.ApprovalsRequested.Inc, metrics.ApprovalDecided
		tools.Approvals.OnExpired = metrics.ApprovalsExpired.Inc
		tools.OnDecided = metrics.ToolCallDecided
		if fs := o.FlowStores; fs != nil && fs.Seen != nil {
			metrics.ShareSessions(fs.Seen, SessionSeenTTL)
		}
		decisions.OnError = func(error) { metrics.DecisionPublishErrors.Inc() }
		inspect.Flow.OnError = func(op string) { metrics.FlowStoreErrors.WithLabelValues(op).Inc() }
		inspect.Sessions.OnError = func(error) { metrics.SessionStoreErrors.Inc() }
		tools.Plans.OnError = func(op string) { metrics.FlowStoreErrors.WithLabelValues("plan_" + op).Inc() }
		quarantines.OnError = func(op string) { metrics.QuarantineErrors.WithLabelValues(op).Inc() }
		playbooks.OnRun = func(name, outcome string) { metrics.PlaybookRuns.WithLabelValues(name, outcome).Inc() }
		playbooks.OnError = func(op string) { metrics.FlowStoreErrors.WithLabelValues(op).Inc() }
		if a2a != nil {
			a2a.OnError = func(op string) { metrics.FlowStoreErrors.WithLabelValues("a2a_" + op).Inc() }
		}
		if reasoning != nil {
			reasoning.OnError = func(op string) { metrics.FlowStoreErrors.WithLabelValues("reasoning_" + op).Inc() }
		}
	}
	quarantines.OnHold = func(held bool) { quarantineHold(metrics, held) }
	g := &Guard{Inspect: inspect, ToolCalls: tools, Bundle: sn.bundle, Detectors: runner, Close: closeAll, Store: pubs.store, opts: o, policy: pol,
		targets: targets, plugins: dets, chosen: &selectionReport{metrics: metrics, cat: inspect.Catalog},
		deployed: deployedFacts{sessionKeys: len(sessions.Keys) > 0}}
	g.deployed.pluginTLS, g.deployed.pluginsPinned = pluginrt.Transports(append(cfg.OfKind("Detector"), cfg.OfKind("Extractor")...))
	g.snap.Store(sn)
	g.selection(sn) // resolve `detector: auto` now, and say what it chose
	current = g.snap.Load
	if a2a != nil {
		// The owner's AgentPolicy may list delegates (ADR-0048 amendment 3).
		a2a.Policy = g.agentPolicy
	}
	if !o.NoResponseInspection {
		inspect.AgentPolicy = g.agentPolicy
	}
	g.injectionNotes(sn)
	// Policy bundles: a refused reload counts, and every load reports its
	// unsigned directories as coverage gaps (ADR-0045, ADR-0018).
	pol.onLoad = func(bs []opa.Bundle) {
		if metrics != nil {
			metrics.PolicyUnsigned.Set(float64(len(PolicyGaps(bs))))
		}
		publishGaps(pubs.findings, sys.IDGen{}, sys.Clock{}, bs)
	}
	if metrics != nil {
		pol.onReject = func(reason string) { metrics.PolicyRejected.WithLabelValues(reason).Inc() }
	}
	pol.onLoad(pol.cur.Load().Bundles())
	// AgentQuarantine resources arrive through the rendered config. With a
	// shared store, those of its namespace are read live from the API (watch
	// cache) instead: their rendered copy lags and would keep a lifted
	// quarantine alive, so loadSnapshot leaves it out.
	quarantines.SetSource(func() []domain.Quarantine { return g.snap.Load().quarantines })
	playbooks.Source = func() []domain.Playbook { return g.snap.Load().playbooks }
	g.Engine = &guard.Engine{
		Inspect: inspect, ToolCalls: tools, Metrics: metrics,
		PriceFor:   func(m string) (guard.Price, bool) { p, ok := g.snap.Load().prices[m]; return p, ok },
		Budget:     &guard.MinuteLimit{Limits: sn.budget},
		Requests:   &guard.MinuteLimit{Limits: sn.requests},
		Decisions:  decisions,
		Extract:    &app.ExtractParts{Extractors: exts},
		Quarantine: quarantines,
		A2A:        a2a,
		Sessions:   sessions,
		Reasoning:  reasoning,
		Routes: func(route string) guard.Route {
			sn := g.snap.Load() // one snapshot and one selection for the call
			return sn.route(g.selection(sn), route)
		},
		Approvals:          tools.Approvals,
		Decode:             guard.DecodeLimits{MaxRequestBytes: o.MaxRequestBytes},
		RequireAgentPolicy: o.RequireAgentPolicy,
		HasAgentPolicies:   func() bool { return len(g.snap.Load().policies) > 0 },
		AgentPolicy:        g.agentPolicy,
	}
	if o.RegressionFile != "" {
		rp := &store.RegressionProbes{Path: o.RegressionFile}
		g.Engine.OnBlockedPrompt = func(c domain.Content, v domain.Verdict) {
			if p, ok := app.RegressionProbe(cat, c, v); ok {
				_ = rp.Add(p)
			}
		}
	}
	return g, nil
}

// Current returns the currently active configuration bundle.
func (g *Guard) Current() *v1alpha1.Bundle { return g.snap.Load().bundle }

// agentPolicy returns the loaded AgentPolicy that covers agent: the first
// whose agents match it. An identity that is not a valid SPIFFE id takes no
// policy; every loaded policy names at least one agent.
func (g *Guard) agentPolicy(agent string) (domain.AgentPolicy, bool) {
	for _, p := range g.snap.Load().policies {
		if domain.AgentMatchesAny(p.Agents, agent) {
			return p, true
		}
	}
	return domain.AgentPolicy{}, false
}

// PolicyGrants returns the AgentPolicy grants in effect, by id, with the
// session each names (empty: every session of the agent). The shared
// state's collector keeps their counters and drops those of another
// session.
func (g *Guard) PolicyGrants() map[string]string {
	out := map[string]string{}
	for _, p := range g.snap.Load().policies {
		for _, gr := range p.Grants {
			out[gr.ID] = gr.Session
		}
	}
	return out
}

// BuiltinDetectors returns the built-in rules: exfiltration URLs
// (CG-EXF-001), system-prompt leaks (CG-SPL-001), dangerous commands
// (CG-CODE-001, CG-AG-006), orders in tool descriptions (CG-PI-003, the rules
// of the agent-config scanner) and package installs (CG-CODE-002/003/004)
// checked against the AI package watchlist and, when intelDir is set, the
// local threat-intel cache and registry-name snapshots.
func BuiltinDetectors(intelDir string) *app.BuiltinDetectors {
	pg := &app.PackageGuard{Watchlist: catalog.AIPackages(), Clock: sys.Clock{}}
	if intelDir != "" {
		pg.Advisories = &store.Advisories{Dir: intelDir}
		// Registry-name snapshots (`intel sync --names`), for CG-CODE-004.
		names := &intel.NameIndex{Dir: intelDir}
		go func() { _ = names.Load() }() // in the background: startup does not wait for millions of names
		pg.Names = names
	}
	return &app.BuiltinDetectors{Packages: pg, ToolOrder: func(text string) string { return rules.ToolOrder([]byte(text)) }}
}

// guardPublishers are where findings and decisions go: the bus (Sink), a
// local store (StoreDir), or both. Decisions can also go to DecisionLines.
type guardPublishers struct {
	findings  ports.FindingPublisher
	decisions ports.DecisionPublisher
	store     *findingstore.Store
}

func publishers(o GuardOptions, cat *domain.Catalog) (guardPublishers, error) {
	var p guardPublishers
	var fs findingstore.TeeFindings
	var ds findingstore.TeeDecisions
	if o.Sink != "" {
		getenv := o.Getenv
		if getenv == nil {
			getenv = os.Getenv
		}
		ce, err := SinkPublisher(o.Sink, "cigua/guard", getenv, cat, ocsf.Product{Name: "Cigua", Vendor: "Cigua", Version: o.Version})
		if err != nil {
			return p, err
		}
		fs, ds = append(fs, ce), append(ds, ce)
	}
	if o.StoreDir != "" {
		st, err := findingstore.OpenStore(o.StoreDir, cat, o.Retention)
		if err != nil {
			return p, err
		}
		p.store = st
		fs, ds = append(fs, st), append(ds, st)
	}
	if o.DecisionLines != nil {
		ds = append(ds, &events.DecisionLines{W: o.DecisionLines})
	}
	if len(fs) > 0 {
		p.findings = fs
	}
	if len(ds) > 0 {
		p.decisions = ds
	}
	return p, nil
}

// quarantineDrainLimit bounds how long Close waits for queued quarantine
// releases: within the 30 s Kubernetes grace period, next to the 10 s the
// servers get to shut down.
const quarantineDrainLimit = 10 * time.Second

// waitAtMost runs wait and returns when it does or after limit, whichever
// comes first; false when the limit was reached.
func waitAtMost(wait func(), limit time.Duration) bool {
	done := make(chan struct{})
	go func() { wait(); close(done) }()
	t := time.NewTimer(limit)
	defer t.Stop()
	select {
	case <-done:
		return true
	case <-t.C:
		return false
	}
}

func withStoreClose(closeAll func(), st *findingstore.Store) func() {
	if st == nil {
		return closeAll
	}
	return func() { closeAll(); _ = st.Close() }
}
