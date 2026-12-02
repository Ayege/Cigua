package inventory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/thureon/thureon/core/app"
	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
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
			a := domain.Asset{Kind: domain.AssetSkill, Name: filepath.Base(dir), Location: dir, Properties: map[string]string{"trust": "unknown"}}
			out = append(out, a)
		case base == "agents.md" || base == "claude.md" || base == "gemini.md":
			out = append(out, domain.Asset{Kind: domain.AssetAgentsMD, Name: d.Name(), Location: rel, Digest: fileSHA(p)})
		case strings.HasSuffix(base, ".prompt") || strings.HasSuffix(base, ".prompt.md"):
			out = append(out, domain.Asset{Kind: domain.AssetPrompt, Name: d.Name(), Location: rel})
		case base == ".mcp.json" || base == "mcp.json" || base == "claude_desktop_config.json" || strings.HasSuffix(base, ".mcp.json"):
			out = append(out, mcpServers(p, rel)...)
		case len(watch) > 0 && isManifest(base):
			out = append(out, packageAssets(p, rel, base, watch)...)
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

type mcpServer struct {
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	URL     string            `json:"url"`
	Type    string            `json:"type"`
	Env     map[string]string `json:"env"`
}

func mcpServers(p, rel string) []domain.Asset {
	b, err := os.ReadFile(p) // #nosec G304 -- inventory of the user's tree
	if err != nil {
		return nil
	}
	// Claude/Cursor/Windsurf use "mcpServers"; VS Code uses "servers" in
	// .vscode/mcp.json and {"mcp": {"servers": ...}} in settings.
	var doc struct {
		MCPServers map[string]mcpServer `json:"mcpServers"`
		Servers    map[string]mcpServer `json:"servers"`
		MCP        struct {
			Servers map[string]mcpServer `json:"servers"`
		} `json:"mcp"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return nil
	}
	servers := doc.MCPServers
	for _, alt := range []map[string]mcpServer{doc.Servers, doc.MCP.Servers} {
		if len(servers) == 0 {
			servers = alt
		}
	}
	var out []domain.Asset
	for name, s := range servers {
		props := map[string]string{"config": rel, "transport": "stdio", "command": strings.TrimSpace(s.Command + " " + strings.Join(s.Args, " "))}
		if s.URL != "" {
			props["transport"], props["url"] = "http", s.URL
		} else if pkg, ok := PackageFromCommand(s.Command, s.Args); ok {
			props[app.PropEcosystem], props[app.PropPackage], props[app.PropVersion] = pkg.Ecosystem, pkg.Name, pkg.Version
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
