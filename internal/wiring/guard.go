// Package wiring builds runtime components from configuration. It is the
// shared composition root for cmd/thureon and cmd/thureon-guard.
package wiring

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/thureon/thureon/adapters/inbound/guard"
	"github.com/thureon/thureon/adapters/outbound/events"
	"github.com/thureon/thureon/adapters/outbound/opa"
	"github.com/thureon/thureon/adapters/outbound/pluginrt"
	"github.com/thureon/thureon/adapters/outbound/store"
	"github.com/thureon/thureon/adapters/outbound/sys"
	"github.com/thureon/thureon/adapters/present/ocsf"
	"github.com/thureon/thureon/api/v1alpha1"
	"github.com/thureon/thureon/catalog"
	"github.com/thureon/thureon/core/app"
	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
)

// GuardOptions configure the runtime guard.
type GuardOptions struct {
	ConfigDir          string // SecurityProfile, GatewayPolicy, AgentPolicy YAML
	PluginsFile        string // Detector plugins
	PolicyDirs         []string
	DefaultProfile     string // profile name used when no GatewayPolicy matches
	RequireAgentPolicy bool
	Registry           prometheus.Registerer
	// RegressionFile, when set, retains blocked prompts as red-team regression
	// probes (opt-in: stores attack payloads).
	RegressionFile string
	// Sink publishes findings as CloudEvents (Knative Broker, SIEM endpoint).
	Sink    string
	Version string
	// IntelDir is the threat-intel cache (`thureon intel sync`) used by the
	// built-in package detector (TH-CODE-002). Empty: typosquat checks only.
	IntelDir string
	// NoBuiltinDetectors disables the built-in rules (TH-EXF-001, TH-CODE-002/003).
	NoBuiltinDetectors bool
}

// Guard is a built runtime guard.
type Guard struct {
	Engine    *guard.Engine
	Inspect   *app.InspectContent
	ToolCalls *app.DecideToolCall
	Bundle    *v1alpha1.Bundle // as loaded at startup; see Current() after reloads
	Detectors ports.DetectorRunner
	Close     func()
	opts      GuardOptions
	snap      atomic.Pointer[snapshot]
}

// snapshot is the hot-reloadable part of the configuration.
type snapshot struct {
	def          domain.Profile
	routeProfile map[string]domain.Profile
	policies     []domain.AgentPolicy
	budget       map[string]int
	prices       map[string]guard.Price
	bundle       *v1alpha1.Bundle
	fingerprint  string
}

// Reload re-reads the config directory; on error the previous configuration
// stays active. It returns true when the configuration changed.
func (g *Guard) Reload() (bool, error) {
	fp, err := fingerprint(g.opts.ConfigDir)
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
	g.snap.Store(sn)
	g.Engine.Budget.SetLimits(sn.budget)
	return true, nil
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

func loadSnapshot(o GuardOptions) (*snapshot, error) {
	b, err := v1alpha1.LoadDir(o.ConfigDir)
	if err != nil {
		return nil, err
	}
	profiles := map[string]domain.Profile{}
	for name, p := range b.Profiles {
		dp, err := p.ToDomain()
		if err != nil {
			return nil, fmt.Errorf("profile %s: %w", name, err)
		}
		profiles[name] = dp
	}
	sn := &snapshot{def: domain.DefaultProfile(), routeProfile: map[string]domain.Profile{}, budget: map[string]int{},
		prices: map[string]guard.Price{}, bundle: b}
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
		if gp.Spec.TokensPerMinute > 0 {
			sn.budget[gp.Spec.TargetRef] = gp.Spec.TokensPerMinute
		}
		if p, ok := profiles[gp.Spec.Profile]; ok {
			sn.routeProfile[gp.Spec.TargetRef] = p
		} else if gp.Spec.Profile != "" {
			return nil, fmt.Errorf("gatewaypolicy %s references unknown profile %q", gp.Name, gp.Spec.Profile)
		}
		for _, pr := range gp.Spec.Providers {
			in, _ := strconv.ParseFloat(pr.CostPer1KInput, 64)
			out, _ := strconv.ParseFloat(pr.CostPer1KOutput, 64)
			if pr.Name != "" && (in > 0 || out > 0) {
				sn.prices[pr.Name] = guard.Price{In: in, Out: out}
			}
		}
	}
	for _, ap := range b.AgentPolicies {
		dp, err := ap.ToDomain()
		if err != nil {
			return nil, fmt.Errorf("agentpolicy %s: %w", ap.Name, err)
		}
		sn.policies = append(sn.policies, dp)
	}
	return sn, nil
}

// BuildGuard wires the guard engine from configuration.
func BuildGuard(ctx context.Context, o GuardOptions) (*Guard, error) {
	sn, err := loadSnapshot(o)
	if err != nil {
		return nil, err
	}
	if sn.fingerprint, err = fingerprint(o.ConfigDir); err != nil {
		return nil, err
	}
	cfg, _, err := pluginrt.ResolveConfig(o.PluginsFile)
	if err != nil {
		return nil, err
	}
	dets, err := pluginrt.NewGRPCDetectors(ctx, cfg.OfKind("Detector"))
	if err != nil {
		return nil, err
	}
	pol, err := opa.New(o.PolicyDirs...)
	if err != nil {
		dets.Close()
		return nil, err
	}
	cat := catalog.Default()
	var runner ports.DetectorRunner = dets
	if !o.NoBuiltinDetectors {
		runner = app.MultiDetectors{dets, BuiltinDetectors(o.IntelDir)}
	}
	inspect := &app.InspectContent{Detectors: runner, Policy: pol, Catalog: cat, Clock: sys.Clock{}, IDs: sys.IDGen{}}
	if o.Sink != "" {
		inspect.Publisher = &events.CloudEvents{Sink: o.Sink, Source: "thureon/guard", Catalog: cat,
			Product: ocsf.Product{Name: "Thureon", Vendor: "Thureon", Version: o.Version}}
	}
	tools := &app.DecideToolCall{Policy: pol, Inspect: inspect}
	var metrics *guard.Metrics
	if o.Registry != nil {
		metrics = guard.NewMetrics(o.Registry)
	}
	g := &Guard{Inspect: inspect, ToolCalls: tools, Bundle: sn.bundle, Detectors: runner, Close: dets.Close, opts: o}
	g.snap.Store(sn)
	g.Engine = &guard.Engine{
		Inspect: inspect, ToolCalls: tools, Metrics: metrics,
		PriceFor:           func(m string) (guard.Price, bool) { p, ok := g.snap.Load().prices[m]; return p, ok },
		Budget:             &guard.TokenBudget{Limits: sn.budget},
		Approvals:          &app.ApproveToolCalls{Store: &store.MemoryApprovals{}, Clock: sys.Clock{}, IDs: sys.IDGen{}},
		RequireAgentPolicy: o.RequireAgentPolicy,
		Profile: func(route string) domain.Profile {
			cur := g.snap.Load()
			if p, ok := cur.routeProfile[route]; ok {
				return p
			}
			return cur.def
		},
		AgentPolicy: func(agent string) (domain.AgentPolicy, bool) {
			for _, p := range g.snap.Load().policies {
				if len(p.Agents) == 0 {
					return p, true
				}
				for _, pat := range p.Agents {
					if globMatch(pat, agent) {
						return p, true
					}
				}
			}
			return domain.AgentPolicy{}, false
		},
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

// globMatch matches "*" across any characters, including "/" (same semantics
// as the Rego bundle's glob.match with null delimiters).
func globMatch(pattern, s string) bool {
	if pattern == s || pattern == "*" {
		return true
	}
	re := "^" + strings.ReplaceAll(regexp.QuoteMeta(pattern), `\*`, ".*") + "$"
	ok, _ := regexp.MatchString(re, s)
	return ok
}

// Current returns the currently active configuration bundle.
func (g *Guard) Current() *v1alpha1.Bundle { return g.snap.Load().bundle }

// BuiltinDetectors returns the built-in rules: exfiltration URLs (TH-EXF-001)
// and package installs (TH-CODE-002/003) checked against the AI package
// watchlist and, when intelDir is set, the local threat-intel cache.
func BuiltinDetectors(intelDir string) *app.BuiltinDetectors {
	pg := &app.PackageGuard{Watchlist: catalog.AIPackages(), Clock: sys.Clock{}}
	if intelDir != "" {
		pg.Advisories = &store.Advisories{Dir: intelDir}
	}
	return &app.BuiltinDetectors{Packages: pg}
}
