// Package wiring builds runtime components from configuration. It is the
// shared composition root for cmd/thureon and cmd/thureon-guard.
package wiring

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/thureon/thureon/adapters/inbound/guard"
	"github.com/thureon/thureon/adapters/outbound/opa"
	"github.com/thureon/thureon/adapters/outbound/pluginrt"
	"github.com/thureon/thureon/adapters/outbound/sys"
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
}

// Guard is a built runtime guard.
type Guard struct {
	Engine    *guard.Engine
	Inspect   *app.InspectContent
	ToolCalls *app.DecideToolCall
	Bundle    *v1alpha1.Bundle
	Detectors ports.DetectorRunner
	Close     func()
}

// BuildGuard wires the guard engine from configuration.
func BuildGuard(ctx context.Context, o GuardOptions) (*Guard, error) {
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
	def := domain.DefaultProfile()
	if o.DefaultProfile != "" {
		p, ok := profiles[o.DefaultProfile]
		if !ok {
			return nil, fmt.Errorf("default profile %q not found in %s", o.DefaultProfile, o.ConfigDir)
		}
		def = p
	} else if p, ok := profiles["default"]; ok {
		def = p
	}
	routeProfile := map[string]domain.Profile{}
	prices := map[string]guard.Price{}
	budget := &guard.TokenBudget{Limits: map[string]int{}}
	for _, gp := range b.GatewayPolicies {
		if gp.Spec.TokensPerMinute > 0 {
			budget.Limits[gp.Spec.TargetRef] = gp.Spec.TokensPerMinute
		}
		if p, ok := profiles[gp.Spec.Profile]; ok {
			routeProfile[gp.Spec.TargetRef] = p
		} else if gp.Spec.Profile != "" {
			return nil, fmt.Errorf("gatewaypolicy %s references unknown profile %q", gp.Name, gp.Spec.Profile)
		}
		for _, pr := range gp.Spec.Providers {
			in, _ := strconv.ParseFloat(pr.CostPer1KInput, 64)
			out, _ := strconv.ParseFloat(pr.CostPer1KOutput, 64)
			if pr.Name != "" && (in > 0 || out > 0) {
				prices[pr.Name] = guard.Price{In: in, Out: out}
			}
		}
	}
	var policies []domain.AgentPolicy
	for _, ap := range b.AgentPolicies {
		dp, err := ap.ToDomain()
		if err != nil {
			return nil, fmt.Errorf("agentpolicy %s: %w", ap.Name, err)
		}
		policies = append(policies, dp)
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
	inspect := &app.InspectContent{Detectors: dets, Policy: pol, Catalog: cat, Clock: sys.Clock{}, IDs: sys.IDGen{}}
	tools := &app.DecideToolCall{Policy: pol, Inspect: inspect}
	var metrics *guard.Metrics
	if o.Registry != nil {
		metrics = guard.NewMetrics(o.Registry)
	}
	eng := &guard.Engine{
		Inspect: inspect, ToolCalls: tools, Prices: prices, Metrics: metrics, Budget: budget,
		RequireAgentPolicy: o.RequireAgentPolicy,
		Profile: func(route string) domain.Profile {
			if p, ok := routeProfile[route]; ok {
				return p
			}
			return def
		},
		AgentPolicy: func(agent string) (domain.AgentPolicy, bool) {
			for _, p := range policies {
				if len(p.Agents) == 0 {
					return p, true
				}
				for _, g := range p.Agents {
					if globMatch(g, agent) {
						return p, true
					}
				}
			}
			return domain.AgentPolicy{}, false
		},
	}
	return &Guard{Engine: eng, Inspect: inspect, ToolCalls: tools, Bundle: b, Detectors: dets, Close: dets.Close}, nil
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
