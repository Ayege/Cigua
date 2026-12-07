// Package pluginrt is the plugin runtime: it runs Detector, Scanner and
// TargetAdapter plugins behind the core ports. Locally (CLI/CI) plugins are
// gRPC endpoints, local commands or containers; in the cluster the operator
// runs them as Pods/Jobs and passes the same configuration.
package pluginrt

import (
	"fmt"
	"os"

	"sigs.k8s.io/yaml"
)

// PluginSpec mirrors the spec of the CiguaPlugin CRD so one file works
// locally and in-cluster.
type PluginSpec struct {
	Name     string            `json:"name"`
	Kind     string            `json:"kind"` // Detector | Scanner | TargetAdapter | InventorySource
	Endpoint string            `json:"endpoint,omitempty"`
	Command  []string          `json:"command,omitempty"`
	Image    string            `json:"image,omitempty"`
	Kinds    []string          `json:"kinds,omitempty"` // scanner target kinds
	Env      map[string]string `json:"env,omitempty"`
	TLS      bool              `json:"tls,omitempty"`
	// TimeoutSeconds bounds batch scanners (default 300).
	TimeoutSeconds int `json:"timeoutSeconds,omitempty"`
	// Shadow runs a Detector in shadow mode (ADR-0035): it never changes a
	// verdict; disagreements with the live decision are recorded. Replaces
	// names the live detector it is a candidate for.
	Shadow   bool   `json:"shadow,omitempty"`
	Replaces string `json:"replaces,omitempty"`
	// ShadowPercent is the share of inspections the shadow sees, 1 to 100
	// (default 100): each shadow adds one plugin call per inspection.
	ShadowPercent int `json:"shadowPercent,omitempty"`
	// Sandbox bounds an image-based scanner run by the local container
	// runtime (user, memory, CPUs, PIDs, /tmp size). Local runtime only: in
	// the cluster the Pod's securityContext and resources apply.
	Sandbox Sandbox `json:"sandbox,omitempty"`
	// MaxInputBytes is a Detector's size budget: the largest content it
	// answers within its deadline (default app.WindowBytes, the largest
	// content the guard sends in one call). A timeout on larger content is
	// the input's doing and never degrades the plugin (B181).
	MaxInputBytes int `json:"maxInputBytes,omitempty"`
}

// Config is a plugins file (cigua-plugins.yaml).
type Config struct {
	Plugins []PluginSpec `json:"plugins"`
}

// LoadConfig reads a plugins file. A missing path returns an empty config.
func LoadConfig(path string) (Config, error) {
	var c Config
	if path == "" {
		return c, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := yaml.UnmarshalStrict(b, &c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	for i, p := range c.Plugins {
		if p.Name == "" || p.Kind == "" {
			return c, fmt.Errorf("%s: plugin %d needs name and kind", path, i)
		}
		if (p.Shadow || p.Replaces != "") && p.Kind != "Detector" {
			return c, fmt.Errorf("%s: plugin %s: shadow and replaces apply to Detector plugins only", path, p.Name)
		}
		if p.Replaces != "" && !p.Shadow {
			return c, fmt.Errorf("%s: plugin %s: replaces needs shadow: true", path, p.Name)
		}
		if p.ShadowPercent != 0 && (!p.Shadow || p.ShadowPercent < 1 || p.ShadowPercent > 100) {
			return c, fmt.Errorf("%s: plugin %s: shadowPercent needs shadow: true and a value from 1 to 100", path, p.Name)
		}
		if p.MaxInputBytes < 0 || p.MaxInputBytes != 0 && p.Kind != "Detector" {
			return c, fmt.Errorf("%s: plugin %s: maxInputBytes applies to Detector plugins and cannot be negative", path, p.Name)
		}
		if p.Replaces == p.Name && p.Name != "" {
			return c, fmt.Errorf("%s: plugin %s cannot replace itself", path, p.Name)
		}
		if err := checkSandbox(p); err != nil {
			return c, fmt.Errorf("%s: %w", path, err)
		}
	}
	return c, nil
}

// OfKind filters plugins by kind.
func (c Config) OfKind(kind string) []PluginSpec {
	var out []PluginSpec
	for _, p := range c.Plugins {
		if p.Kind == kind {
			out = append(out, p)
		}
	}
	return out
}
