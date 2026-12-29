package inventory

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

// PackageFromCommand returns the package an MCP server launch command runs,
// read by the agent-config scanner's launch reader (app.Launches and
// Launch.Package): npx, bunx, pnpx, uvx, uv tool run and pipx run, the
// package managers' runners (npm exec, pnpm dlx, yarn dlx, bun x), and any
// of them behind cmd /c, a shell, env or PowerShell. Version is empty when
// unpinned. It is the first of PackagesFromCommand.
func PackageFromCommand(command string, args []string) (domain.PackageRef, bool) {
	refs, _ := PackagesFromCommand(command, args)
	if len(refs) == 0 {
		return domain.PackageRef{}, false
	}
	return refs[0], true
}

// PackagesFromCommand returns every package the command may run: each
// reading of each launch (Launch.Packages), when a runner flag the table
// lacks may or may not take a value (npx --fetch-retries 3 pkg) or npx -c
// runs a line of its own, so the inventory matches advisories against all
// of them, not the one the command's author put first. whole
// is false when the line has more commands or launchers than the reader
// follows (app.Launches): the packages are then not all it runs.
func PackagesFromCommand(command string, args []string) (refs []domain.PackageRef, whole bool) {
	if len(args) == 0 { // command given as one string
		f := strings.Fields(command)
		if len(f) == 0 {
			return nil, true
		}
		command, args = f[0], f[1:]
	}
	var out []domain.PackageRef
	launches, whole := app.Launches(command, args)
	for _, l := range launches {
		eco, specs := l.Packages()
		for _, spec := range specs {
			if p, ok := parseSpec(eco, spec); ok && !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out, whole
}

var (
	pyReq   = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(?:(===?|@)\s*([A-Za-z0-9.+!_-]+))?`)
	npmSpec = regexp.MustCompile(`^(@[a-z0-9._~-]+/[a-z0-9._~-]+|[a-z0-9._~-]+)(?:@(.+))?$`)
	exactV  = regexp.MustCompile(`^v?[0-9][0-9A-Za-z.+-]*$`)
)

// parseSpec parses "name@1.2.3" (npm) or "name==1.2.3" / "name@1.2.3" (PyPI).
func parseSpec(eco, s string) (domain.PackageRef, bool) {
	if eco == domain.EcosystemNPM {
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
	case base == "go.mod":
		for _, m := range goRequire.FindAllSubmatch(b, -1) {
			all = append(all, domain.PackageRef{Ecosystem: domain.EcosystemGo, Name: string(m[1]), Version: string(m[2])})
		}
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
		// a Go module of a later major version is on the list by its first name
		if watch[p.Key()] || p.Ecosystem == domain.EcosystemGo && watch[goMajor.ReplaceAllString(p.Key(), "")] {
			out = append(out, p)
		}
	}
	return out
}

var (
	// goRequire is a line of go.mod that names a module and its version, alone
	// or in a require block.
	goRequire = regexp.MustCompile(`(?m)^[ \t]*(?:require[ \t]+)?([a-z0-9][\w.-]*\.[a-z]+/[\w./~-]+)[ \t]+v([0-9][\w.+-]*)[ \t]*(?://.*)?\r?$`)
	goMajor   = regexp.MustCompile(`/v[0-9]+$`)
)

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

// packageAssets returns the watchlisted packages of one manifest, and whether
// the file could be read.
func packageAssets(p, rel, base string, watch map[string]bool) ([]domain.Asset, bool) {
	b, err := os.ReadFile(p) // #nosec G304 -- inventory of the user's tree
	if err != nil {
		return nil, false
	}
	var out []domain.Asset
	for _, pkg := range manifestPackages(base, b, watch) {
		out = append(out, packageAsset(rel, pkg))
	}
	return out, true
}

// packageAsset builds the inventory asset for a declared dependency.
func packageAsset(rel string, p domain.PackageRef) domain.Asset {
	return domain.Asset{Kind: domain.AssetPackage, Name: p.Name, Location: rel + "#" + p.Name, Properties: map[string]string{
		"manifest": rel, app.PropEcosystem: p.Ecosystem, app.PropPackage: p.Name, app.PropVersion: p.Version}}
}
