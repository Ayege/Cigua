// Package pluginrt is the plugin runtime: it runs Detector, Scanner and
// TargetAdapter plugins behind the core ports. Locally (CLI/CI) plugins are
// gRPC endpoints, local commands or containers; in the cluster detectors and
// extractors are Deployments the chart runs, and the worker runs Scanner
// plugins as sandboxed Jobs (JobScanners), from the same configuration.
package pluginrt

import (
	"fmt"
	"os"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/adapters/outbound/credentials/mtls"
	"github.com/ayege/cigua/core/domain"
)

// The Kinds of a plugin: a Detector judges traffic, an Extractor turns
// media into text, a Scanner judges files in a batch scan.
const (
	KindDetector  = "Detector"
	KindExtractor = "Extractor"
	KindScanner   = "Scanner"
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
	// TLS turns on mTLS to a gRPC plugin (ADR-0046 decision 1): the caller
	// presents the certificate of the plugins file's tls block and accepts
	// only a plugin that is Identity. Off, the endpoint must be on loopback
	// or a Unix socket, or Plaintext must be set.
	TLS bool `json:"tls,omitempty"`
	// Identity pins who the plugin is: SPIFFE id patterns
	// ("spiffe://cluster.local/ns/cigua/sa/cigua-coraza"; a trailing "*"
	// matches any suffix) or, for a certificate without a SPIFFE id, DNS
	// names. Required with tls.
	Identity []string `json:"identity,omitempty"`
	// Plaintext allows plaintext to an endpoint that is not on loopback or
	// a Unix socket. Development only: anything on the path can read the
	// content and answer for the plugin.
	Plaintext bool `json:"plaintext,omitempty"`
	// ClientTLS is the caller's certificate for mTLS, from the plugins
	// file's tls block (or the CLI's --tls-* flags).
	ClientTLS mtls.Files `json:"-"`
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
	// Sandbox bounds an image-based scanner (user, memory, CPUs, PIDs, /tmp
	// size): run by the local container runtime, or as a Job in the cluster,
	// where the PID limit is the node's.
	Sandbox Sandbox `json:"sandbox,omitempty"`
	// MaxInputBytes is a Detector's size budget: the largest content it
	// answers within its deadline (default app.WindowBytes, the largest
	// content the guard sends in one call). A timeout on larger content is
	// the input's doing and never degrades the plugin.
	MaxInputBytes int `json:"maxInputBytes,omitempty"`
	// Reads are the files a Scanner reads. A scan lists the files of a known
	// model format (catalog/model-formats.yaml) that no scanner reads
	// (CG-SC-011); a scanner that states nothing reads none, except the
	// reference pickle scanner, which ships its own (PickleReads).
	Reads []domain.ReadClaim `json:"reads,omitempty"`
	// BringYourOwn records why the operator runs a plugin Cigua does not
	// admit (ADR-0079): not a reference plugin of the plugin index, or a
	// +byo build. It turns the protection review's CG-POS-030 finding into
	// information; it does not lift a profile's spec.detectors.source:
	// admitted.
	BringYourOwn string `json:"bringYourOwn,omitempty"`
	// NotAdmitted is why the plugin index does not admit the plugin, set by
	// MarkAdmission; "" when it does.
	NotAdmitted string `json:"-"`

	// unavailable, when set, is why the plugin cannot run; a scan names it
	// and fails closed. Only BuiltinConfig sets it.
	unavailable string
}

// Config is a plugins file (cigua-plugins.yaml).
type Config struct {
	// TLS is the caller's certificate for mTLS to the plugins with tls: true
	// (ADR-0046 decision 1).
	TLS     *TLSFilesSpec `json:"tls,omitempty"`
	Plugins []PluginSpec  `json:"plugins"`
}

// TLSFilesSpec names the caller's certificate, its key and the trust
// bundle that signs the plugins' certificates: an X.509-SVID written by
// the SPIFFE CSI driver or spiffe-helper, or a cert-manager Certificate's
// Secret. The files are read again on every handshake.
type TLSFilesSpec struct {
	Cert   string `json:"cert"`
	Key    string `json:"key"`
	Bundle string `json:"bundle"`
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
	return ParseConfig(path, b)
}

// ParseConfig is LoadConfig for the bytes of a plugins file called path, so
// that a caller can take them from a git revision instead of the disk.
func ParseConfig(path string, b []byte) (Config, error) {
	var c Config
	if err := yaml.UnmarshalStrict(b, &c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	if t := c.TLS; t != nil && (t.Cert == "" || t.Key == "" || t.Bundle == "") {
		return c, fmt.Errorf("%s: tls needs cert, key and bundle", path)
	}
	for i := range c.Plugins {
		if c.Plugins[i].TLS && c.TLS != nil {
			c.Plugins[i].ClientTLS = mtls.Files{Cert: c.TLS.Cert, Key: c.TLS.Key, Bundle: c.TLS.Bundle}
		}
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
		if len(p.Reads) > 0 && p.Kind != KindScanner {
			return c, fmt.Errorf("%s: plugin %s: reads applies to Scanner plugins only", path, p.Name)
		}
		if err := domain.ValidateClaims(p.Reads); err != nil {
			return c, fmt.Errorf("%s: plugin %s: %w", path, p.Name, err)
		}
		if p.Replaces == p.Name && p.Name != "" {
			return c, fmt.Errorf("%s: plugin %s cannot replace itself", path, p.Name)
		}
		if err := checkSandbox(p); err != nil {
			return c, fmt.Errorf("%s: %w", path, err)
		}
		if p.Endpoint != "" || p.TLS || p.Plaintext || len(p.Identity) > 0 {
			if err := checkTransport(p); err != nil {
				return c, fmt.Errorf("%s: %w", path, err)
			}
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
