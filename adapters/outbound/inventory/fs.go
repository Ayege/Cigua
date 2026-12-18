package inventory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Filesystem discovers models, datasets, MCP servers, Agent Skills,
// AGENTS.md and prompts in a source tree.
type Filesystem struct {
	Root       string
	TrustStore ports.TrustStore // optional: skill trust state
	HashLimit  int64            // hash files up to this size (default 512 MiB)
	// Watch lists the AI packages reported from dependency manifests and lock
	// files (catalog.AIPackages). MCP server packages are always reported.
	Watch []domain.PackageRef
}

// Name implements ports.InventorySource.
func (f *Filesystem) Name() string { return "filesystem" }

var (
	modelExt   = map[string]bool{".safetensors": true, ".gguf": true, ".onnx": true, ".pt": true, ".pth": true, ".bin": true, ".ckpt": true, ".pkl": true, ".h5": true, ".keras": true, ".tflite": true, ".mlmodel": true, ".joblib": true}
	datasetExt = map[string]bool{".parquet": true, ".arrow": true, ".jsonl": true, ".csv": true, ".tfrecord": true}
	skip       = map[string]bool{".git": true, "node_modules": true, ".venv": true, "venv": true, "vendor": true, "__pycache__": true}
)

// Discover implements ports.InventorySource.
func (f *Filesystem) Discover(ctx context.Context) ([]domain.Asset, error) {
	limit := f.HashLimit
	if limit == 0 {
		limit = 512 << 20
	}
	watch := map[string]bool{}
	for _, p := range f.Watch {
		watch[p.Key()] = true
	}
	var out []domain.Asset
	err := filepath.WalkDir(f.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skip[d.Name()] && p != f.Root {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(f.Root, p)
		rel = filepath.ToSlash(rel)
		base := strings.ToLower(d.Name())
		ext := strings.ToLower(filepath.Ext(base))
		switch {
		case modelExt[ext] && !strings.HasSuffix(base, ".sig.json"):
			a := domain.Asset{Kind: domain.AssetModel, Name: d.Name(), Location: rel, Properties: map[string]string{"format": strings.TrimPrefix(ext, ".")}}
			a.Properties["signed"] = "false"
			for _, sig := range []string{p + ".sig.json", filepath.Dir(p) + ".sig.json"} {
				if _, err := os.Stat(sig); err == nil {
					a.Properties["signed"] = "true"
				}
			}
			if info, err := d.Info(); err == nil && info.Size() <= limit {
				a.Digest = fileSHA(p)
			}
			out = append(out, a)
		case datasetExt[ext] && inDataDir(rel):
			out = append(out, domain.Asset{Kind: domain.AssetDataset, Name: d.Name(), Location: rel, Properties: map[string]string{"format": strings.TrimPrefix(ext, ".")}})
		case base == "skill.md":
			dir := filepath.Dir(rel)
			a := domain.Asset{Kind: domain.AssetSkill, Name: filepath.Base(dir), Location: dir, Properties: map[string]string{"trust": valUnknown}}
			out = append(out, a)
		case base == "agents.md" || base == "claude.md" || base == "gemini.md":
			out = append(out, domain.Asset{Kind: domain.AssetAgentsMD, Name: d.Name(), Location: rel, Digest: fileSHA(p)})
		case strings.HasSuffix(base, ".prompt") || strings.HasSuffix(base, ".prompt.md"):
			out = append(out, domain.Asset{Kind: domain.AssetPrompt, Name: d.Name(), Location: rel})
		case len(watch) > 0 && isManifest(base):
			out = append(out, packageAssets(p, rel, base, watch)...)
		case mcpCandidate(p, ext):
			out = append(out, mcpServers(p, rel, d)...)
		}
		return nil
	})
	if f.TrustStore != nil {
		ds, _ := f.TrustStore.List(ctx)
		byName := map[string]string{}
		for _, d := range ds {
			byName[d.Name] = string(d.State)
		}
		for i := range out {
			if out[i].Kind == domain.AssetSkill {
				if st, ok := byName[out[i].Name]; ok {
					out[i].Properties["trust"] = st
				}
			}
		}
	}
	return out, err
}

func inDataDir(rel string) bool {
	for _, part := range strings.Split(rel, "/") {
		switch strings.ToLower(part) {
		case "data", "dataset", "datasets", "training", "rag", "corpus":
			return true
		}
	}
	return false
}

func isManifest(base string) bool {
	switch base {
	case "pyproject.toml", "uv.lock", "poetry.lock", "package.json", "package-lock.json":
		return true
	}
	return strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt")
}

// maxMCPConfig is the largest file read as an MCP config: the agent-config
// scanner's limit for any configuration file.
const maxMCPConfig = 5 << 20

// mcpCandidate reports a file that may be an MCP client config: one of the
// scanner's names, or a JSON, TOML or YAML file, whose content decides
// (app.MCPConfigFormat, B328).
func mcpCandidate(p, ext string) bool {
	switch ext {
	case ".json", ".jsonc", ".toml", ".yaml", ".yml":
		return true
	}
	return app.IsMCPConfigName(p)
}

// mcpServers lists the servers of an MCP client config as the agent-config
// scanner reads it (B133, B328): picked by the scanner's names or by content
// (app.MCPConfigFormat), so other JSON, TOML and YAML is never decoded;
// every client's layout, JSON with comments, Claude Code's per-project
// servers in ~/.claude.json, Codex TOML and goose YAML.
func mcpServers(p, rel string, d fs.DirEntry) []domain.Asset {
	if info, err := d.Info(); err != nil || !info.Mode().IsRegular() || info.Size() > maxMCPConfig {
		return nil
	}
	b, err := os.ReadFile(p) // #nosec G304 -- inventory of the user's tree
	if err != nil {
		return nil
	}
	var servers map[string]app.MCPServer
	switch app.MCPConfigFormat(p, b) {
	case app.MCPJSON:
		if doc, err := app.DecodeJSONC(b); err == nil {
			servers = app.MCPServers(doc)
		}
	case app.MCPTOML:
		servers = app.MCPServersTOML(b)
	case app.MCPYAML:
		// The scanner's yamlServers: the core has no YAML parser.
		var doc map[string]any
		if yaml.Unmarshal(b, &doc) == nil {
			servers = app.MCPServers(doc)
		}
	}
	var out []domain.Asset
	for name, s := range servers {
		props := map[string]string{"config": rel, "transport": "stdio", "command": strings.TrimSpace(s.Command + " " + strings.Join(s.Args, " "))}
		if s.URL != "" {
			props["transport"], props["url"] = "http", s.URL
		} else {
			pkgs, whole := PackagesFromCommand(s.Command, s.Args)
			if !whole { // more than the reader follows: the packages are not all it runs (B561)
				props[app.PropLaunchUnread] = "true"
			}
			if len(pkgs) > 0 {
				pkg := pkgs[0]
				props[app.PropEcosystem], props[app.PropPackage], props[app.PropVersion] = pkg.Ecosystem, pkg.Name, pkg.Version
				if len(pkgs) > 1 { // every package the command may run is matched (B419 audit)
					props[app.PropAlsoPackages] = app.AlsoPackages(pkgs[1:])
				}
			}
		}
		props["secrets_in_config"] = "false"
		for _, v := range s.Env {
			if secretValue.MatchString(v) {
				props["secrets_in_config"] = "true"
			}
		}
		out = append(out, domain.Asset{Kind: domain.AssetMCPServer, Name: name, Location: rel + "#" + name, Properties: props})
	}
	return out
}

func fileSHA(p string) string {
	fh, err := os.Open(p) // #nosec G304 -- inventory of the user's tree
	if err != nil {
		return ""
	}
	defer fh.Close()
	h := sha256.New()
	if _, err := io.Copy(h, fh); err != nil {
		return ""
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}
