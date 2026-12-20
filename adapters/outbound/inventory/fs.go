package inventory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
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

var _ ports.PartialInventorySource = (*Filesystem)(nil)

// Name implements ports.InventorySource.
func (f *Filesystem) Name() string { return "filesystem" }

var (
	modelExt   = map[string]bool{".safetensors": true, ".gguf": true, ".onnx": true, ".pt": true, ".pth": true, ".bin": true, ".ckpt": true, ".pkl": true, ".h5": true, ".keras": true, ".tflite": true, ".mlmodel": true, ".joblib": true}
	datasetExt = map[string]bool{".parquet": true, ".arrow": true, ".jsonl": true, ".csv": true, ".tfrecord": true}
	skip       = map[string]bool{".git": true, "node_modules": true, ".venv": true, "venv": true, "vendor": true, "__pycache__": true}
)

// Discover implements ports.InventorySource.
func (f *Filesystem) Discover(ctx context.Context) ([]domain.Asset, error) {
	assets, _, err := f.DiscoverPartial(ctx)
	return assets, err
}

// DiscoverPartial implements ports.PartialInventorySource: source code,
// container files and Kubernetes manifests can name a model or run a model
// server, and this source does not read them for that (unreadKind).
func (f *Filesystem) DiscoverPartial(ctx context.Context) ([]domain.Asset, []domain.UnreadInput, error) {
	limit := f.HashLimit
	if limit == 0 {
		limit = 512 << 20
	}
	watch := map[string]bool{}
	for _, p := range f.Watch {
		watch[p.Key()] = true
	}
	var out []domain.Asset
	unread := map[string]int{}           // kind -> files
	closed, firstClosed := 0, error(nil) // directories that could not be read
	err := filepath.WalkDir(f.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil && p == f.Root {
			return err
		}
		if err != nil { // the rest of the tree is still listed, and the source reports that it failed
			if closed++; firstClosed == nil {
				firstClosed = err
			}
			return nil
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
		if k := unreadKind(base, ext); k != "" && d.Type().IsRegular() {
			unread[k]++
		}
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
			pkgs, read := packageAssets(p, rel, base, watch)
			if out = append(out, pkgs...); !read && d.Type().IsRegular() {
				unread[unreadConfig]++
			}
		case mcpCandidate(p, ext):
			b := readConfig(p, d)
			out = append(out, mcpServers(p, rel, b)...)
			switch {
			case isCompose(base, ext) || !d.Type().IsRegular():
			case b == nil && (isYAML(ext) || isClientConfig(p, base)): // other JSON and TOML over the limit is data
				unread[unreadConfig]++
			case isYAML(ext) && isKubernetesManifest(b):
				unread[unreadManifests]++
			}
		}
		return nil
	})
	if firstClosed != nil {
		err = errors.Join(err, fmt.Errorf("%d directories could not be read, the first: %w", closed, firstClosed))
	}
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
	var left []domain.UnreadInput
	for _, k := range []string{unreadSource, unreadDockerfiles, unreadCompose, unreadModelfiles, unreadManifests, unreadConfig} {
		if unread[k] > 0 {
			left = append(left, domain.UnreadInput{Kind: k, Files: unread[k]})
		}
	}
	return out, left, err
}

// The kinds of files that can name a model and are not read for one, in the
// order they are reported.
const (
	unreadSource      = "source code files"
	unreadDockerfiles = "Dockerfiles"
	unreadCompose     = "Compose files"
	unreadModelfiles  = "Ollama Modelfiles"
	unreadManifests   = "Kubernetes manifests"
	unreadConfig      = "configuration files too large or not readable"
)

var sourceExt = map[string]bool{
	".py": true, ".pyi": true, ".pyx": true, ".ipynb": true, ".js": true, ".jsx": true, ".mjs": true, ".cjs": true, ".ts": true, ".tsx": true, ".mts": true, ".cts": true,
	".vue": true, ".svelte": true, ".go": true, ".rs": true, ".java": true, ".kt": true, ".kts": true, ".scala": true, ".groovy": true, ".clj": true,
	".rb": true, ".php": true, ".cs": true, ".fs": true, ".vb": true, ".swift": true, ".m": true, ".dart": true, ".lua": true, ".pl": true,
	".ex": true, ".exs": true, ".r": true, ".jl": true, ".c": true, ".h": true, ".cc": true, ".cpp": true, ".hpp": true,
	".sh": true, ".bash": true, ".zsh": true, ".fish": true, ".ps1": true, ".bat": true, ".cmd": true,
}

// unreadKind is the kind of a file, by its lower-case name, that can name a
// model and is not read for one, or "". A Kubernetes manifest has no name of
// its own: its content tells (isKubernetesManifest).
func unreadKind(base, ext string) string {
	switch {
	case sourceExt[ext]: // dockerfile.go is Go
		return unreadSource
	case isDockerfile(base, ext):
		return unreadDockerfiles
	case isCompose(base, ext):
		return unreadCompose
	case base == "modelfile" || strings.HasPrefix(base, "modelfile.") || ext == ".modelfile":
		return unreadModelfiles
	}
	return ""
}

// isDockerfile accepts the names docker and podman build from: Dockerfile,
// Dockerfile.gpu, Dockerfile-gpu, gpu.Dockerfile and the same with
// Containerfile.
func isDockerfile(base, ext string) bool {
	switch ext {
	case ".dockerignore", ".containerignore", ".md", ".json", ".yaml", ".yml", ".txt":
		return false
	}
	for _, n := range []string{"dockerfile", "containerfile"} {
		rest, ok := strings.CutPrefix(base, n)
		if ok && (rest == "" || strings.ContainsRune(".-_", rune(rest[0]))) || ext == "."+n {
			return true
		}
	}
	return false
}

// composeName matches the word "compose" in a file name: compose.yaml,
// docker-compose.prod.yml, podman-compose.yml, but not docker-composer.yaml.
var composeName = regexp.MustCompile(`(^|[-_.])compose[-_.]`)

func isCompose(base, ext string) bool { return isYAML(ext) && composeName.MatchString(base) }

func isYAML(ext string) bool { return ext == ".yaml" || ext == ".yml" }

// isKubernetesManifest reports YAML with apiVersion and kind at the top
// level, templated (Helm) or not. It is not decoded: a template is not YAML
// until it is rendered.
func isKubernetesManifest(b []byte) bool {
	return topLevelKey(b, "apiVersion:") && topLevelKey(b, "kind:")
}

func topLevelKey(b []byte, key string) bool {
	return bytes.HasPrefix(b, []byte(key)) || bytes.Contains(b, []byte("\n"+key))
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
// (app.MCPConfigFormat).
func mcpCandidate(p, ext string) bool {
	switch ext {
	case ".json", ".jsonc", ".toml", ".yaml", ".yml":
		return true
	}
	return app.IsMCPConfigName(p)
}

// isClientConfig reports an MCP client configuration by its name alone, for a
// file whose content was not read: the scanner's names, and the two files that
// are otherwise recognised by content, ~/.claude.json and Codex's config.toml.
func isClientConfig(p, base string) bool {
	return app.IsMCPConfigName(p) || base == ".claude.json" ||
		base == "config.toml" && filepath.Base(filepath.Dir(p)) == ".codex"
}

// readConfig returns a configuration file's content, or nil when it is not a
// regular file, is over maxMCPConfig or cannot be read.
func readConfig(p string, d fs.DirEntry) []byte {
	if info, err := d.Info(); err != nil || !info.Mode().IsRegular() || info.Size() > maxMCPConfig {
		return nil
	}
	b, err := os.ReadFile(p) // #nosec G304 -- inventory of the user's tree
	if err != nil {
		return nil
	}
	return b
}

// mcpServers lists the servers of an MCP client config as the agent-config
// scanner reads it: picked by the scanner's names or by content
// (app.MCPConfigFormat), so other JSON, TOML and YAML is never decoded;
// every client's layout, JSON with comments, Claude Code's per-project
// servers in ~/.claude.json, Codex TOML and goose YAML.
func mcpServers(p, rel string, b []byte) []domain.Asset {
	if b == nil {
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
			if !whole { // more than the reader follows: the packages are not all it runs
				props[app.PropLaunchUnread] = "true"
			}
			if len(pkgs) > 0 {
				pkg := pkgs[0]
				props[app.PropEcosystem], props[app.PropPackage], props[app.PropVersion] = pkg.Ecosystem, pkg.Name, pkg.Version
				if len(pkgs) > 1 { // every package the command may run is matched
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
