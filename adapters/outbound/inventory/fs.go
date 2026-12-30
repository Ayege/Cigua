package inventory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/adapters/present/cyclonedx"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Filesystem discovers models, datasets, MCP servers, Agent Skills,
// AGENTS.md and prompts in a source tree, and the models its code and
// configuration name.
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

// DiscoverPartial implements ports.PartialInventorySource: a file that can
// name a model and is too large, not readable or a list of many models is
// counted, not read (modelAssets).
func (f *Filesystem) DiscoverPartial(ctx context.Context) ([]domain.Asset, []domain.UnreadInput, error) {
	limit := f.HashLimit
	if limit == 0 {
		limit = 512 << 20
	}
	watch := map[string]bool{}
	for _, p := range f.Watch {
		watch[p.Key()] = true
	}
	files, err := f.walk()
	beside := besideBins(files)
	for i := range files {
		files[i].beside = beside[filepath.Dir(files[i].path)]
	}
	found := make([]fileFound, len(files))
	app.ForEach(len(files), readParallel, func(i int) { found[i] = readFile(files[i], watch, limit) })
	var out []domain.Asset
	unread := map[string]int{} // kind -> files
	for _, r := range found {
		out = append(out, r.assets...)
		for _, k := range r.unread {
			unread[k]++
		}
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
	for _, k := range []string{unreadSource, unreadConfig, unreadLists, unreadTests} {
		if unread[k] > 0 {
			left = append(left, domain.UnreadInput{Kind: k, Files: unread[k]})
		}
	}
	return out, left, err
}

// readParallel bounds the files read at a time: most of the source's time on a
// large tree is waiting for the disk.
const readParallel = 8

// isModel tells a model from the file of another program with the same
// extension: a .bin that neither its name, the files beside it nor its content
// says is a model, and a .pth that lists paths for Python.
func isModel(p, name, ext string, beside domain.Neighbours) bool {
	if ext != ".bin" && ext != ".pth" {
		return true
	}
	head := headOf(p)
	if ext == ".pth" {
		return !domain.PythonPathFile(name, head)
	}
	if domain.ModelContent(head) {
		return true
	}
	return domain.ModelNamed(name, filepath.Dir(p), beside)
}

// besideBins reads, once each, the names in the directories that hold a .bin.
func besideBins(files []treeFile) map[string]domain.Neighbours {
	bins, names := map[string]bool{}, map[string][]string{}
	for _, f := range files {
		if strings.EqualFold(filepath.Ext(f.path), ".bin") {
			bins[filepath.Dir(f.path)] = true
		}
	}
	for _, f := range files {
		if dir := filepath.Dir(f.path); bins[dir] {
			names[dir] = append(names[dir], filepath.Base(f.path))
		}
	}
	out := map[string]domain.Neighbours{}
	for dir, ns := range names {
		out[dir] = domain.NeighboursOf(ns)
	}
	return out
}

func headOf(p string) []byte {
	f, err := os.Open(p) // #nosec G304 -- inventory of the user's tree
	if err != nil {
		return nil
	}
	defer f.Close() // #nosec G307 -- read only
	b := make([]byte, domain.HeadBytes)
	n, _ := io.ReadFull(f, b)
	return b[:n]
}

// treeFile is a file of the walked tree.
type treeFile struct {
	path, rel string
	entry     fs.DirEntry
	// moduleCache marks a file of the Go module cache, where an MCP config is
	// found by its file name alone.
	moduleCache bool
	// beside is what the names in the directory of a .bin say of it.
	beside domain.Neighbours
}

// walk lists the files under Root in the order of the walk. It does not enter
// a directory of skip below Root and does not follow links. A directory that
// cannot be read leaves the rest of the tree listed, and the error says how
// many there were.
func (f *Filesystem) walk() ([]treeFile, error) {
	abs, err := filepath.Abs(f.Root)
	if err != nil {
		return nil, err
	}
	var files []treeFile
	moduleCache := ""                    // the Go module cache the walk is in, with its trailing separator
	closed, firstClosed := 0, error(nil) // directories that could not be read
	err = filepath.WalkDir(f.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil && p == f.Root {
			return err
		}
		if err != nil {
			if closed++; firstClosed == nil {
				firstClosed = err
			}
			return nil
		}
		rel, _ := filepath.Rel(f.Root, p)
		rel = filepath.ToSlash(rel)
		if !d.IsDir() {
			cached := moduleCache != "" && strings.HasPrefix(p, moduleCache)
			files = append(files, treeFile{path: p, rel: rel, entry: d, moduleCache: cached})
			return nil
		}
		if p == f.Root { // a tree the user names is read like any other
			return nil
		}
		if skip[d.Name()] { // history and dependencies, not files of the project
			return filepath.SkipDir
		}
		if strings.HasSuffix("/"+filepath.ToSlash(filepath.Join(abs, rel)), "/go/pkg/mod") {
			moduleCache = p + string(filepath.Separator)
		}
		return nil
	})
	if firstClosed != nil {
		err = errors.Join(err, fmt.Errorf("%d directories could not be read, the first: %w", closed, firstClosed))
	}
	return files, err
}

// fileFound is what one file adds to the list, and the kinds it counts as when
// it was not read.
type fileFound struct {
	assets []domain.Asset
	unread []string
}

// readFile lists what a file adds. It is called for several files at once.
func readFile(t treeFile, watch map[string]bool, limit int64) (r fileFound) {
	p, rel, d := t.path, t.rel, t.entry
	base := strings.ToLower(d.Name())
	ext := strings.ToLower(filepath.Ext(base))
	content := sync.OnceValue(func() []byte { return readConfig(p, d) })
	mcp := func() {
		b := content()
		r.assets = append(r.assets, mcpServers(p, rel, b)...)
		if b == nil && !isYAML(ext) && isClientConfig(p, base) && d.Type().IsRegular() { // other JSON and TOML over the limit is data
			r.unread = append(r.unread, unreadConfig)
		}
	}
	if readsModels(base, ext) && d.Type().IsRegular() {
		named, left := modelAssets(rel, base, ext, content())
		r.assets = append(r.assets, named...)
		if left != "" {
			r.unread = append(r.unread, left)
		}
	}
	switch {
	case modelExt[ext] && isModel(p, d.Name(), ext, t.beside):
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
		r.assets = append(r.assets, a)
	case datasetExt[ext] && inDataDir(rel):
		r.assets = append(r.assets, domain.Asset{Kind: domain.AssetDataset, Name: d.Name(), Location: rel, Properties: map[string]string{"format": strings.TrimPrefix(ext, ".")}})
	case base == "skill.md":
		dir := filepath.Dir(rel)
		r.assets = append(r.assets, domain.Asset{Kind: domain.AssetSkill, Name: filepath.Base(dir), Location: dir, Properties: map[string]string{"trust": valUnknown}})
	case base == "agents.md" || base == "claude.md" || base == "gemini.md":
		r.assets = append(r.assets, domain.Asset{Kind: domain.AssetAgentsMD, Name: d.Name(), Location: rel, Digest: fileSHA(p)})
	case strings.HasSuffix(base, ".prompt") || strings.HasSuffix(base, ".prompt.md"):
		r.assets = append(r.assets, domain.Asset{Kind: domain.AssetPrompt, Name: d.Name(), Location: rel})
	case len(watch) > 0 && isManifest(base):
		pkgs, read := packageAssets(p, rel, base, watch)
		if r.assets = append(r.assets, pkgs...); !read && d.Type().IsRegular() {
			r.unread = append(r.unread, unreadConfig)
		}
	case mcpCandidate(p, ext) && (!t.moduleCache || isClientConfig(p, base)):
		mcp()
	}
	return r
}

const extJSON = ".json"

// The kinds of files that can name a model and are not read for one, in the
// order they are reported.
const (
	unreadSource = "source code files too large or not readable"
	unreadConfig = "configuration files too large or not readable"
	unreadLists  = "lists of many models"
	unreadTests  = "tests that name a model"
)

var sourceExt = map[string]bool{
	".py": true, ".pyi": true, ".pyx": true, ".ipynb": true, ".js": true, ".jsx": true, ".mjs": true, ".cjs": true, ".ts": true, ".tsx": true, ".mts": true, ".cts": true,
	".vue": true, ".svelte": true, ".go": true, ".rs": true, ".java": true, ".kt": true, ".kts": true, ".scala": true, ".groovy": true, ".clj": true,
	".rb": true, ".php": true, ".cs": true, ".fs": true, ".vb": true, ".swift": true, ".m": true, ".dart": true, ".lua": true, ".pl": true,
	".ex": true, ".exs": true, ".r": true, ".jl": true, ".c": true, ".h": true, ".cc": true, ".cpp": true, ".hpp": true,
	".sh": true, ".bash": true, ".zsh": true, ".fish": true, ".ps1": true, ".bat": true, ".cmd": true,
}

// readsModels reports a file, by its lower-case name, that is read for the
// models it names: code, container files, configuration and scripts. A
// package manifest or a lock file names packages.
func readsModels(base, ext string) bool {
	if isJSON(ext) || isYAML(ext) || configExt[ext] {
		return !strings.HasSuffix(strings.TrimSuffix(base, ext), "-lock") && base != "packages.lock.json" && base != "cargo.toml" && base != "package.json" && base != "pyproject.toml"
	}
	return sourceExt[ext] || isDockerfile(base, ext) || isModelfile(base, ext) || strings.HasPrefix(base, ".env") || base == "makefile" || base == "justfile"
}

func isModelfile(base, ext string) bool {
	return base == "modelfile" || strings.HasPrefix(base, "modelfile.") || ext == ".modelfile"
}

// inTests matches a path that holds tests or their fixtures: the models named
// there are not the ones the application uses.
var inTests = regexp.MustCompile(`(?i)(^|/)(tests?|__tests__|__snapshots__|testdata|fixtures|cassettes|specs?|e2e)/|(^|/)(test_|conftest)[^/]*$|[._-](test|tests|spec)\.[^/]+$`)

// translations matches a file of interface text in one language, such as
// i18n/messages/de.json or locales/pt-BR/chat.ts: a key with "model" in its
// name holds a label there ("Built-in"), not a model.
var translations = regexp.MustCompile(`(?i)(^|/)(i18n|l10n|intl|locales?|translations?)/(.*/)?[a-z]{2}([-_][a-z]{2,4})?(/[^/]+)?\.[a-z]+$`)

// modelAssets lists the models a file names, each at FILE#NAME, as Cisco AI
// BOM locates them, so one found by both is one asset. A model that is only
// named is an endpoint, not a model: there is no artifact whose signature
// could be checked (CG-POS-005). unread is the kind the file counts as when
// it is not read (b is nil) or is a list of models.
func modelAssets(rel, base, ext string, b []byte) (out []domain.Asset, unread string) {
	switch {
	case b != nil:
	case sourceExt[ext]:
		return nil, unreadSource
	case isJSON(ext) || ext == ".toml": // data, unless an MCP client's name says otherwise
		return nil, ""
	default:
		return nil, unreadConfig
	}
	if translations.MatchString(rel) {
		return nil, ""
	}
	found, list := modelNames(base, ext, b)
	if list {
		return nil, unreadLists
	}
	if len(found) > 0 && inTests.MatchString(rel) && !strings.HasPrefix(rel, ".github/") {
		return nil, unreadTests
	}
	for _, m := range found {
		props := map[string]string{"file": rel}
		if m.line > 0 {
			props["line"] = strconv.Itoa(m.line)
		}
		if m.setting {
			m.name = "${" + m.name + "}"
			props["unresolved"] = valTrue
		}
		if m.server {
			props["serves_models"] = valTrue
		} else {
			props[cyclonedx.PropNamedModel] = valTrue
		}
		out = append(out, domain.Asset{Kind: domain.AssetEndpoint, Name: m.name, Location: rel + "#" + m.name, Properties: props})
	}
	return out, ""
}

// isDockerfile accepts the names docker and podman build from: Dockerfile,
// Dockerfile.gpu, Dockerfile-gpu, gpu.Dockerfile and the same with
// Containerfile.
func isDockerfile(base, ext string) bool {
	switch ext {
	case ".dockerignore", ".containerignore", ".md", extJSON, ".yaml", ".yml", ".txt":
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

// configExt are the endings of configuration files, beside JSON and YAML.
var configExt = set(".toml .ini .cfg .conf .properties .env .tf .tfvars .hcl .mk")

func isJSON(ext string) bool { return ext == extJSON || ext == ".jsonc" }

func isYAML(ext string) bool { return ext == ".yaml" || ext == ".yml" }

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
	case "go.mod", "pyproject.toml", "uv.lock", "poetry.lock", "package.json", "package-lock.json":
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
	case extJSON, ".jsonc", ".toml", ".yaml", ".yml":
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
	for _, name := range slices.Sorted(maps.Keys(servers)) {
		s := servers[name]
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
