package pluginrt

import (
	"os"
	"os/exec"
	"path/filepath"
)

// Reference scanner executables shipped next to the thureon binary (or on PATH).
const (
	AgentConfigScannerBin = "thureon-agent-config-scanner"
	PickleScannerBin      = "thureon-pickle-scanner"
)

// DefaultConfigPaths are searched when no --plugins flag is given.
var DefaultConfigPaths = []string{".thureon/plugins.yaml", ".thureon/plugins.yml"}

// ResolveConfig loads an explicit plugins file, else a default file in the
// working directory, else the built-in reference scanners.
func ResolveConfig(explicit string) (Config, string, error) {
	if explicit != "" {
		c, err := LoadConfig(explicit)
		return c, explicit, err
	}
	for _, p := range DefaultConfigPaths {
		if _, err := os.Stat(p); err == nil {
			c, err := LoadConfig(p)
			return c, p, err
		}
	}
	return BuiltinConfig(), "built-in", nil
}

// BuiltinConfig returns the reference scanners. A missing executable is still
// listed so the scan fails closed with a clear "scanner failed" reason.
func BuiltinConfig() Config {
	return Config{Plugins: []PluginSpec{
		{Name: "agent-config", Kind: "Scanner", Command: []string{locate(AgentConfigScannerBin, "agent-config-scanner")},
			Kinds: []string{"mcp_config", "mcp_tools", "skill", "agents_md", "prompt"}},
		{Name: "pickle", Kind: "Scanner", Command: []string{locate(PickleScannerBin)},
			Kinds: []string{"model"}},
	}}
}

// locate finds an executable next to the running binary, then on PATH.
// Alternative names cover `go install` (binary named after its directory).
func locate(names ...string) string {
	for _, name := range names {
		if exe, err := os.Executable(); err == nil {
			if real, err := filepath.EvalSymlinks(exe); err == nil {
				exe = real
			}
			p := filepath.Join(filepath.Dir(exe), name)
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return names[0]
}
