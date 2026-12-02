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

// PluginSpec mirrors the spec of the ThureonPlugin CRD so one file works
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
}

// Config is a plugins file (thureon-plugins.yaml).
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
