package app

import (
	"context"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
)

// Package detections in generated code and shell tool calls.
const (
	// IDMaliciousPackage is TH-CODE-002: install of a known-malicious package.
	IDMaliciousPackage domain.DetectionID = "TH-CODE-002"
	// IDTyposquatPackage is TH-CODE-003: install of a probable typosquat of a
	// well-known AI package.
	IDTyposquatPackage domain.DetectionID = "TH-CODE-003"
)

const (
	typosquatScore   = 0.7
	typosquatMinName = 5 // shorter names collide by chance
)

// PackageGuard checks package installs against the local threat-intel cache
// (AdvisoryStore, filled by `thureon intel sync`) and against the AI package
// watchlist. It never queries a registry on the request path (SEC-14).
type PackageGuard struct {
	Advisories ports.AdvisoryStore // optional: without it only typosquats are found
	Watchlist  []domain.PackageRef // well-known names typosquats imitate
	Clock      ports.Clock
	// Refresh is how long the in-memory advisory index is reused (default 5m).
	Refresh time.Duration

	mu     sync.Mutex
	loaded time.Time
	index  map[string][]domain.Advisory // PackageKey -> malicious advisories
	known  map[string]map[string]bool   // ecosystem -> watchlist keys
}

// Detect returns detections for every install command in text.
func (g *PackageGuard) Detect(ctx context.Context, text string) []domain.Detection {
	installs := ParseInstalls(text)
	if len(installs) == 0 {
		return nil
	}
	index, known := g.snapshot(ctx)
	var out []domain.Detection
	for _, in := range installs {
		span := []domain.Span{{Start: in.Start, End: in.End}}
		if id, ok := maliciousMatch(index[in.Ref.Key()], in.Ref); ok {
			out = append(out, domain.Detection{ID: IDMaliciousPackage, Score: 1, Detector: DetectorPackages, Spans: span,
				Message: in.Ref.Ecosystem + " package " + in.Ref.Name + " is known malicious (" + id + ")"})
			continue
		}
		if target, ok := typosquatOf(in.Ref, known[in.Ref.Ecosystem]); ok {
			out = append(out, domain.Detection{ID: IDTyposquatPackage, Score: typosquatScore, Detector: DetectorPackages, Spans: span,
				Message: in.Ref.Ecosystem + " package " + in.Ref.Name + " is one edit away from " + target})
		}
	}
	return out
}

func maliciousMatch(advs []domain.Advisory, ref domain.PackageRef) (string, bool) {
	for _, a := range advs {
		if ok, _ := a.Affects(ref); ok {
			return a.ID, true
		}
	}
	return "", false
}

// snapshot returns the advisory index, reloading it after Refresh. A failed
// reload keeps the previous index: a broken cache must not disable the check.
func (g *PackageGuard) snapshot(ctx context.Context) (map[string][]domain.Advisory, map[string]map[string]bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.known == nil {
		g.known = map[string]map[string]bool{}
		for _, p := range g.Watchlist {
			if g.known[p.Ecosystem] == nil {
				g.known[p.Ecosystem] = map[string]bool{}
			}
			g.known[p.Ecosystem][p.Key()] = true
		}
	}
	refresh := g.Refresh
	if refresh <= 0 {
		refresh = 5 * time.Minute
	}
	now := time.Now()
	if g.Clock != nil {
		now = g.Clock.Now()
	}
	if g.Advisories != nil && (g.index == nil || now.Sub(g.loaded) >= refresh) {
		if advs, err := g.Advisories.List(ctx); err == nil {
			idx := map[string][]domain.Advisory{}
			for _, a := range advs {
				if !a.Malicious {
					continue
				}
				for _, ap := range a.Affected {
					k := domain.PackageKey(ap.Ecosystem, ap.Name)
					idx[k] = append(idx[k], a)
				}
			}
			g.index, g.loaded = idx, now
		}
	}
	return g.index, g.known
}

// typosquatOf reports a watchlist name one edit (insert, delete, substitute or
// adjacent swap) away from ref. Names on the watchlist are never typosquats.
func typosquatOf(ref domain.PackageRef, known map[string]bool) (string, bool) {
	key := ref.Key()
	if known[key] {
		return "", false
	}
	prefix := domain.PackageKey(ref.Ecosystem, "") // "<ecosystem>/"
	name := strings.TrimPrefix(key, prefix)
	if len(name) < typosquatMinName {
		return "", false
	}
	var hits []string
	for k := range known {
		if cand, ok := strings.CutPrefix(k, prefix); ok && len(cand) >= typosquatMinName && oneEdit(name, cand) {
			hits = append(hits, cand)
		}
	}
	if len(hits) == 0 {
		return "", false
	}
	sort.Strings(hits) // deterministic message
	return hits[0], true
}

// oneEdit reports whether a and b differ by exactly one Damerau edit.
func oneEdit(a, b string) bool {
	if a == b {
		return false
	}
	la, lb := len(a), len(b)
	if la-lb > 1 || lb-la > 1 {
		return false
	}
	i := 0
	for i < la && i < lb && a[i] == b[i] {
		i++
	}
	switch {
	case la == lb:
		if a[i+1:] == b[i+1:] {
			return true // substitution
		}
		return i+1 < la && a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:] // swap
	case la > lb:
		return a[i+1:] == b[i:]
	default:
		return a[i:] == b[i+1:]
	}
}

// Install is one package named by an install command.
type Install struct {
	Ref        domain.PackageRef
	Start, End int // byte span of the package token
}

var reInstall = regexp.MustCompile(`(?m)(?:^|[\s;&|(` + "`" + `$])` +
	`(?P<cmd>(?:python3?\s+-m\s+)?pip3?\s+install|uv\s+pip\s+install|uv\s+add|poetry\s+add|pipx\s+(?:install|run)|uvx|` +
	`npm\s+(?:install|i|add)|yarn\s+(?:global\s+)?add|pnpm\s+(?:add|install|i)|bun\s+(?:add|install|i)|npx(?:\s+-y)?)` +
	`(?P<args>[^\n;&|]*)`)

// pip flags whose next token is a value, not a package.
var flagValue = map[string]bool{"-r": true, "--requirement": true, "-c": true, "--constraint": true, "-e": true,
	"--editable": true, "-i": true, "--index-url": true, "--extra-index-url": true, "-f": true, "--find-links": true,
	"--target": true, "-t": true, "--prefix": true, "--python": true, "-p": true, "--registry": true, "--package": true}

// ParseInstalls extracts packages from pip, uv, poetry, pipx, npm, yarn, pnpm,
// bun and npx commands in text. Paths, URLs and VCS references are skipped.
func ParseInstalls(text string) []Install {
	var out []Install
	for _, m := range reInstall.FindAllStringSubmatchIndex(text, -1) {
		cmd := text[m[2]:m[3]]
		eco := "PyPI"
		if strings.HasPrefix(cmd, "npm") || strings.HasPrefix(cmd, "yarn") || strings.HasPrefix(cmd, "pnpm") ||
			strings.HasPrefix(cmd, "bun") || strings.HasPrefix(cmd, "npx") {
			eco = "npm"
		}
		single := strings.HasPrefix(cmd, "npx") || cmd == "uvx" || strings.HasPrefix(cmd, "pipx")
		args, base := text[m[4]:m[5]], m[4]
		// Stop at the end of inline code or a shell comment.
		if i := strings.IndexAny(args, "`#"); i >= 0 {
			args = args[:i]
		}
		skip := false
		for _, tok := range tokens(args) {
			word := args[tok[0]:tok[1]]
			if skip {
				skip = false
				continue
			}
			if strings.HasPrefix(word, "-") {
				skip = flagValue[word]
				continue
			}
			if ref, ok := parsePackage(eco, strings.Trim(word, `"'`)); ok {
				out = append(out, Install{Ref: ref, Start: base + tok[0], End: base + tok[1]})
			}
			if single {
				break // npx/uvx/pipx run take one package; the rest are its arguments
			}
		}
	}
	return out
}

func tokens(s string) [][2]int {
	var out [][2]int
	start := -1
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ' ' || s[i] == '\t' || s[i] == '`' {
			if start >= 0 {
				out = append(out, [2]int{start, i})
				start = -1
			}
		} else if start < 0 {
			start = i
		}
	}
	return out
}

var (
	rePyName  = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?(?:\s*(?:==|===)\s*([A-Za-z0-9.+!_-]+))?(?:[<>=!~;,].*)?$`)
	reNpmName = regexp.MustCompile(`^((?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*)(?:@([A-Za-z0-9.+_^~<>=-]+))?$`)
)

func parsePackage(eco, word string) (domain.PackageRef, bool) {
	if word == "" || strings.Contains(word, "://") || strings.HasPrefix(word, ".") || strings.HasPrefix(word, "/") ||
		strings.HasPrefix(word, "~") || strings.HasPrefix(word, "git+") || strings.HasSuffix(word, ".whl") ||
		strings.HasSuffix(word, ".txt") || strings.HasSuffix(word, ".tgz") || strings.HasSuffix(word, ".tar.gz") {
		return domain.PackageRef{}, false
	}
	if eco == "npm" {
		m := reNpmName.FindStringSubmatch(word)
		if m == nil {
			return domain.PackageRef{}, false
		}
		v := m[2]
		if v != "" && !isExactVersion(v) {
			v = ""
		}
		return domain.PackageRef{Ecosystem: eco, Name: m[1], Version: v}, true
	}
	if strings.Contains(word, "/") {
		return domain.PackageRef{}, false
	}
	m := rePyName.FindStringSubmatch(word)
	if m == nil {
		return domain.PackageRef{}, false
	}
	return domain.PackageRef{Ecosystem: eco, Name: m[1], Version: m[2]}, true
}

func isExactVersion(v string) bool {
	return v != "" && v[0] >= '0' && v[0] <= '9' && !strings.ContainsAny(v, "^~<>= ")
}
