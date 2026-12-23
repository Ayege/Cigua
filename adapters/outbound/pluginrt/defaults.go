package pluginrt

import (
	"os"
	"os/exec"
	"path/filepath"
)

// Reference scanner executables shipped next to the cigua binary (or on PATH).
const (
	AgentConfigScannerBin = "cigua-agent-config-scanner"
	PickleScannerBin      = "cigua-pickle-scanner"
)

// DefaultConfigPaths are searched when no --plugins flag is given.
var DefaultConfigPaths = []string{".cigua/plugins.yaml", ".cigua/plugins.yml"}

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

// BuiltinConfig returns the reference scanners. Each is looked for next to
// the running binary, then on PATH (the release archive and the container
// image). A binary that carries a scanner (a `go install`ed cigua) falls back
// to it: the agent-config scanner runs from the binary itself
// (SelfAgentConfig), and the pickle scanner is written to the cache directory
// and checked against its SHA-256 (ExtractEmbeddedPickle). A scanner found
// nowhere is still listed, so the scan fails closed with a clear "scanner
// failed" reason.
func BuiltinConfig() Config {
	agent := PluginSpec{Name: "agent-config", Kind: KindScanner, Command: []string{locate(AgentConfigScannerBin, "agent-config-scanner")},
		Kinds: []string{"mcp_config", "mcp_tools", "skill", "agents_md", "prompt"}}
	if _, ok := find(AgentConfigScannerBin, "agent-config-scanner"); !ok && SelfAgentConfig != nil {
		agent.Command = SelfAgentConfig()
	}
	pickle := PluginSpec{Name: "pickle", Kind: KindScanner, Command: []string{locate(PickleScannerBin)}, Kinds: []string{"model"}}
	if _, ok := find(PickleScannerBin); !ok && len(EmbeddedPickle.Source) > 0 {
		if p, err := ExtractEmbeddedPickle(); err != nil {
			pickle.unavailable = "the pickle scanner built into cigua cannot be written: " + err.Error()
		} else {
			pickle.Command = []string{p}
		}
	}
	return Config{Plugins: []PluginSpec{agent, pickle}}
}

// locate finds an executable next to the running binary, then on PATH.
// Alternative names cover `go install` (binary named after its directory).
// A name found nowhere comes back as the first, for the error to name.
func locate(names ...string) string {
	if p, ok := find(names...); ok {
		return p
	}
	return names[0]
}

// find is locate, saying whether it found one.
func find(names ...string) (string, bool) {
	for _, name := range names {
		if exe, err := os.Executable(); err == nil {
			if real, err := filepath.EvalSymlinks(exe); err == nil {
				exe = real
			}
			p := filepath.Join(filepath.Dir(exe), name)
			if _, err := os.Stat(p); err == nil {
				return p, true
			}
		}
		if p, err := exec.LookPath(name); err == nil {
			return p, true
		}
	}
	return "", false
}
