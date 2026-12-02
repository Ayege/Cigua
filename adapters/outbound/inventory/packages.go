package inventory

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// PackageFromCommand returns the package an MCP server launch command runs,
// for launchers that name one: npx, bunx, pnpm/yarn dlx (npm) and uvx,
// uv tool run, pipx run (PyPI). Version is empty when unpinned.
func PackageFromCommand(command string, args []string) (domain.PackageRef, bool) {
	argv := append([]string{filepath.Base(command)}, args...)
	if len(argv) == 1 { // command given as one string
		argv = strings.Fields(command)
		if len(argv) == 0 {
			return domain.PackageRef{}, false
		}
		argv[0] = filepath.Base(argv[0])
	}
	var eco string
	rest := argv[1:]
	switch argv[0] {
	case "npx", "bunx":
		eco = "npm"
	case "pnpm", "yarn":
		if len(rest) == 0 || rest[0] != "dlx" {
			return domain.PackageRef{}, false
		}
		eco, rest = "npm", rest[1:]
	case "uvx":
		eco = domain.EcosystemPyPI
	case "uv":
		if len(rest) < 2 || rest[0] != "tool" || rest[1] != "run" {
			return domain.PackageRef{}, false
		}
		eco, rest = domain.EcosystemPyPI, rest[2:]
	case "pipx":
		if len(rest) == 0 || rest[0] != "run" {
			return domain.PackageRef{}, false
		}
		eco, rest = domain.EcosystemPyPI, rest[1:]
	default:
		return domain.PackageRef{}, false
	}
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		switch {
		case a == "--package" || a == "-p" || a == "--from" || a == "--spec":
			if i+1 < len(rest) {
				return parseSpec(eco, rest[i+1])
			}
			return domain.PackageRef{}, false
		case strings.HasPrefix(a, "--package=") || strings.HasPrefix(a, "--from=") || strings.HasPrefix(a, "--spec="):
			return parseSpec(eco, a[strings.IndexByte(a, '=')+1:])
		case strings.HasPrefix(a, "-"):
			continue
		default:
			return parseSpec(eco, a)
		}
	}
	return domain.PackageRef{}, false
}

var (
	pyReq   = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(?:(===?|@)\s*([A-Za-z0-9.+!_-]+))?`)
	npmSpec = regexp.MustCompile(`^(@[a-z0-9._~-]+/[a-z0-9._~-]+|[a-z0-9._~-]+)(?:@(.+))?$`)
	exactV  = regexp.MustCompile(`^v?[0-9][0-9A-Za-z.+-]*$`)
)

// parseSpec parses "name@1.2.3" (npm) or "name==1.2.3" / "name@1.2.3" (PyPI).
func parseSpec(eco, s string) (domain.PackageRef, bool) {
	if eco == "npm" {
		m := npmSpec.FindStringSubmatch(strings.ToLower(s))
		if m == nil {
			return domain.PackageRef{}, false
		}
		v := m[2]
		if !exactV.MatchString(v) { // "latest", "^1.0", ranges: unpinned
			v = ""
		}
		return domain.PackageRef{Ecosystem: eco, Name: m[1], Version: strings.TrimPrefix(v, "v")}, true
	}
	m := pyReq.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return domain.PackageRef{}, false
	}
	return domain.PackageRef{Ecosystem: eco, Name: m[1], Version: m[4]}, true
}

// manifestPackages returns watchlisted packages declared in a dependency
// manifest or lock file, or nil when base is not one Cigua reads.
func manifestPackages(base string, b []byte, watch map[string]bool) []domain.PackageRef {
	var all []domain.PackageRef
	switch {
	case strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"):
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if i := strings.Index(line, " #"); i >= 0 {
				line = line[:i]
			}
			if line == "" || line[0] == '#' || line[0] == '-' {
				continue
			}
			if p, ok := parseSpec(domain.EcosystemPyPI, line); ok {
				all = append(all, p)
			}
		}
	case base == "pyproject.toml":
		for _, m := range quoted.FindAllStringSubmatch(string(b), -1) {
			if p, ok := parseSpec(domain.EcosystemPyPI, m[1]); ok {
				all = append(all, p)
			}
		}
	case base == "uv.lock" || base == "poetry.lock":
		all = tomlLockPackages(b)
	case base == "package.json":
		var doc struct {
			Dependencies    map[string]string `json:"dependencies"`
			DevDependencies map[string]string `json:"devDependencies"`
		}
		if json.Unmarshal(b, &doc) == nil {
			for _, deps := range []map[string]string{doc.Dependencies, doc.DevDependencies} {
				for n, v := range deps {
					if !exactV.MatchString(v) {
						v = ""
					}
					all = append(all, domain.PackageRef{Ecosystem: "npm", Name: n, Version: v})
				}
			}
		}
	case base == "package-lock.json":
		var doc struct {
			Packages map[string]struct {
				Version string `json:"version"`
			} `json:"packages"`
		}
		if json.Unmarshal(b, &doc) == nil {
			for path, p := range doc.Packages {
				i := strings.LastIndex(path, "node_modules/")
				if i < 0 {
					continue
				}
				all = append(all, domain.PackageRef{Ecosystem: "npm", Name: path[i+len("node_modules/"):], Version: p.Version})
			}
		}
	default:
		return nil
	}
	var out []domain.PackageRef
	for _, p := range all {
		if watch[p.Key()] {
			out = append(out, p)
		}
	}
	return out
}

var quoted = regexp.MustCompile(`"([A-Za-z0-9][A-Za-z0-9._\[\], -]*(?:[=<>~!]=?[^"]*)?)"`)

// tomlLockPackages reads name/version pairs from [[package]] tables of
// uv.lock and poetry.lock without a TOML dependency.
func tomlLockPackages(b []byte) []domain.PackageRef {
	var out []domain.PackageRef
	var cur *domain.PackageRef
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "[[package]]":
			out = append(out, domain.PackageRef{Ecosystem: domain.EcosystemPyPI})
			cur = &out[len(out)-1]
		case strings.HasPrefix(line, "["):
			cur = nil
		case cur != nil && strings.HasPrefix(line, "name = "):
			cur.Name = strings.Trim(strings.TrimPrefix(line, "name = "), `"`)
		case cur != nil && strings.HasPrefix(line, "version = "):
			cur.Version = strings.Trim(strings.TrimPrefix(line, "version = "), `"`)
		}
	}
	return out
}

// packageAssets reads one manifest and returns its watchlisted packages.
func packageAssets(p, rel, base string, watch map[string]bool) []domain.Asset {
	b, err := os.ReadFile(p) // #nosec G304 -- inventory of the user's tree
	if err != nil {
		return nil
	}
	var out []domain.Asset
	for _, pkg := range manifestPackages(base, b, watch) {
		out = append(out, packageAsset(rel, pkg))
	}
	return out
}

// packageAsset builds the inventory asset for a declared dependency.
func packageAsset(rel string, p domain.PackageRef) domain.Asset {
	return domain.Asset{Kind: domain.AssetPackage, Name: p.Name, Location: rel + "#" + p.Name, Properties: map[string]string{
		"manifest": rel, app.PropEcosystem: p.Ecosystem, app.PropPackage: p.Name, app.PropVersion: p.Version}}
}
