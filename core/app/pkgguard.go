package app

import (
	"cmp"
	"context"
	"iter"
	"maps"
	"net"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Package detections in generated code and shell tool calls.
const (
	// IDMaliciousPackage is CG-CODE-002: install of a known-malicious package.
	IDMaliciousPackage domain.DetectionID = "CG-CODE-002"
	// IDTyposquatPackage is CG-CODE-003: install of a probable typosquat of a
	// well-known AI package.
	IDTyposquatPackage domain.DetectionID = "CG-CODE-003"
	// IDUnknownPackage is CG-CODE-004: install of a name its registry does
	// not list (a hallucinated name, or one an attacker can still register).
	IDUnknownPackage domain.DetectionID = "CG-CODE-004"
)

const (
	typosquatScore   = 0.7
	typosquatMinName = 5 // shorter names collide by chance
	// untrustedSourceScore: install from a plaintext or bare-IP source.
	untrustedSourceScore = 0.7
	// otherSourceScore: a watchlisted name from a non-default registry or a
	// direct URL. Below the default threshold: private mirrors and installs
	// from a project's own repository are common and legitimate.
	otherSourceScore = 0.45
	// unknownPackageScore: a name missing from the registry snapshot.
	// Reported, not fired, by default: the snapshot can be up to a day old
	// and private packages are installed from the default index when pip or
	// npm is configured with a private mirror Cigua cannot see. A profile
	// makes it flag or block with a lower threshold.
	unknownPackageScore = 0.45
)

// PackageGuard checks package installs against the local threat-intel cache
// (AdvisoryStore, filled by `cigua intel sync`) and against the AI package
// watchlist. It never queries a registry on the request path (SEC-14).
type PackageGuard struct {
	Advisories ports.AdvisoryStore // optional: without it only typosquats are found
	Watchlist  []domain.PackageRef // well-known names typosquats imitate
	// Names is the offline registry-name snapshot (optional): without it no
	// CG-CODE-004 is reported.
	Names ports.PackageNameIndex
	Clock ports.Clock
	// Refresh is how long the in-memory advisory index is reused (default 5m).
	Refresh time.Duration

	mu     sync.Mutex
	loaded time.Time                    // last reload attempt (success or not)
	index  map[string][]domain.Advisory // PackageKey -> malicious advisories
	known  map[string]map[string]bool   // ecosystem -> normalized watchlist names
}

// Detect returns detections for every package install in text: commands,
// requirements blocks and dependency manifests.
func (g *PackageGuard) Detect(ctx context.Context, text string) []domain.Detection {
	installs := ParseInstalls(text)
	if len(installs) == 0 {
		return nil
	}
	index, known := g.snapshot(ctx)
	var out []domain.Detection
	squat := map[string]string{} // package key -> typosquat target ("" = none), once per name
	for _, in := range installs {
		span := []domain.Span{{Start: in.Start, End: in.End}}
		key := in.Ref.Key()
		if id, ok := maliciousMatch(index[key], in.Ref); ok {
			out = append(out, domain.Detection{ID: IDMaliciousPackage, Score: 1, Detector: DetectorPackages, Spans: span,
				Message: in.Ref.Ecosystem + " package " + in.Ref.Name + " is known malicious (" + id + ")"})
			continue
		}
		target, seen := squat[key]
		if !seen {
			target, _ = typosquatOf(in.Ref, known[in.Ref.Ecosystem])
			squat[key] = target
		}
		if target != "" {
			out = append(out, domain.Detection{ID: IDTyposquatPackage, Score: typosquatScore, Detector: DetectorPackages, Spans: span,
				Message: in.Ref.Ecosystem + " package " + in.Ref.Name + " is one edit away from " + target})
			continue
		}
		if g.unknown(in, known) {
			out = append(out, domain.Detection{ID: IDUnknownPackage, Score: unknownPackageScore, Detector: DetectorPackages, Spans: span,
				Message: in.Ref.Ecosystem + " package " + in.Ref.Name + " is not listed in the local registry snapshot (possibly hallucinated)"})
		}
		src, how := in.Direct, "directly from "
		if src == "" {
			src, how = in.Index, "from the package index "
		}
		if src == "" {
			continue
		}
		host, insecure, canonical := sourceTrust(src)
		watched := known[in.Ref.Ecosystem][strings.TrimPrefix(key, domain.PackageKey(in.Ref.Ecosystem, ""))]
		switch {
		case insecure:
			// Plaintext or a bare public IP: whoever answers decides what is installed.
			out = append(out, domain.Detection{ID: IDTyposquatPackage, Score: untrustedSourceScore, Detector: DetectorPackages, Spans: span,
				Message: in.Ref.Ecosystem + " package " + in.Ref.Name + " is installed " + how + host + " (plaintext or bare-IP host, not a registry)"})
		case watched && !canonical:
			// A well-known name from somewhere else: possibly an impersonation
			// (dependency confusion, a look-alike repository). Reported only.
			out = append(out, domain.Detection{ID: IDTyposquatPackage, Score: otherSourceScore, Detector: DetectorPackages, Spans: span,
				Message: "well-known " + in.Ref.Ecosystem + " package " + in.Ref.Name + " is installed " + how + host + ", not from its default registry"})
		}
	}
	return out
}

// unknown reports an install of a name the registry snapshot does not list.
// Only plain registry installs count: a direct URL, a custom index (its
// packages need not be public), a conda channel (names differ from PyPI) and
// an npm scope (usually a private registry) are skipped, as are watchlisted
// names and ecosystems the snapshot does not cover.
func (g *PackageGuard) unknown(in Install, known map[string]map[string]bool) bool {
	if g.Names == nil || in.Direct != "" {
		return false
	}
	if in.Index != "" {
		if _, _, canonical := sourceTrust(in.Index); !canonical {
			return false
		}
	}
	switch in.Tool {
	case "conda", "mamba", "micromamba":
		return false
	}
	if in.Ref.Ecosystem == domain.EcosystemNPM && strings.HasPrefix(in.Ref.Name, "@") {
		return false
	}
	if known[in.Ref.Ecosystem][strings.TrimPrefix(in.Ref.Key(), domain.PackageKey(in.Ref.Ecosystem, ""))] {
		return false
	}
	exists, covered := g.Names.Lookup(in.Ref.Ecosystem, in.Ref.Name)
	return covered && !exists
}

// Registries and indexes that are the default (or a vendor's official one)
// for their ecosystem. A custom --index-url to one of these is not reported.
var canonicalIndexHosts = map[string]bool{
	"pypi.org": true, "files.pythonhosted.org": true, "download.pytorch.org": true, "pypi.nvidia.com": true,
	"registry.npmjs.org": true, "registry.yarnpkg.com": true, "conda.anaconda.org": true, "repo.anaconda.com": true,
	"rubygems.org": true, "crates.io": true, "index.crates.io": true, "proxy.golang.org": true,
}

// sourceTrust classifies an index or direct-install URL without resolving or
// fetching it (SEC-14). Hosts are read by the URL reader flow control and
// the exfiltration detector share (parseWebURL, B218); when WHATWG and RFC
// 3986 parsers find different hosts, both must pass. insecure: plaintext to
// a non-local host, or a public IP literal. canonical: every host is a
// default registry. host is the one that decided: the first insecure, else
// the first not canonical.
func sourceTrust(src string) (host string, insecure, canonical bool) {
	w, ok := parseWebURL(strings.TrimPrefix(src, "git+"))
	if !ok {
		return "an unparseable URL", false, false
	}
	plaintext := w.scheme == "http" || w.scheme == "git" || w.scheme == "ftp"
	host, canonical = w.host, true
	bad := ""
	for _, h := range w.hosts() {
		if bad == "" && !localHost(h) && (plaintext || net.ParseIP(h) != nil) {
			bad = h
		}
		if canonical && !canonicalIndexHosts[h] {
			host, canonical = h, false
		}
	}
	if bad != "" {
		return bad, true, canonical
	}
	return host, false, canonical
}

// localHost reports a loopback, private or link-local address, or a name
// reserved for local use.
func localHost(h string) bool {
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
	}
	return h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal")
}

func maliciousMatch(advs []domain.Advisory, ref domain.PackageRef) (string, bool) {
	for _, a := range advs {
		if ok, _ := a.Affects(ref); ok {
			return a.ID, true
		}
	}
	return "", false
}

// snapshot returns the advisory index, reloading it after Refresh. The first
// load holds the lock so no request skips the check; later refreshes read the
// cache outside the lock while requests keep using the previous index. A
// failed reload keeps the previous index (a broken cache must not disable the
// check) and waits a full Refresh before trying again.
func (g *PackageGuard) snapshot(ctx context.Context) (map[string][]domain.Advisory, map[string]map[string]bool) {
	g.mu.Lock()
	if g.known == nil {
		g.known = map[string]map[string]bool{}
		for _, p := range g.Watchlist {
			if g.known[p.Ecosystem] == nil {
				g.known[p.Ecosystem] = map[string]bool{}
			}
			g.known[p.Ecosystem][strings.TrimPrefix(p.Key(), domain.PackageKey(p.Ecosystem, ""))] = true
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
	index, known := g.index, g.known
	if g.Advisories == nil || (!g.loaded.IsZero() && now.Sub(g.loaded) < refresh) {
		g.mu.Unlock()
		return index, known
	}
	g.loaded = now
	if index == nil {
		defer g.mu.Unlock()
		g.index = g.load(ctx)
		return g.index, known
	}
	g.mu.Unlock()
	if fresh := g.load(ctx); fresh != nil {
		g.mu.Lock()
		g.index = fresh
		g.mu.Unlock()
		return fresh, known
	}
	return index, known
}

// load reads the cache and indexes malicious advisories; nil on error.
func (g *PackageGuard) load(ctx context.Context) map[string][]domain.Advisory {
	advs, err := g.Advisories.List(ctx)
	if err != nil {
		return nil
	}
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
	return idx
}

// typosquatOf reports a watchlist name one edit (insert, delete, substitute or
// adjacent swap) away from ref, the alphabetically first if several match.
// Names on the watchlist are never typosquats.
func typosquatOf(ref domain.PackageRef, known map[string]bool) (string, bool) {
	name := strings.TrimPrefix(ref.Key(), domain.PackageKey(ref.Ecosystem, ""))
	if known[name] || len(name) < typosquatMinName {
		return "", false
	}
	best := ""
	for cand := range known {
		if len(cand) >= typosquatMinName && oneEdit(name, cand) && (best == "" || cand < best) {
			best = cand
		}
	}
	return best, best != ""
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

// Install is one package named by an install command, a requirements block
// or a dependency manifest.
type Install struct {
	Ref        domain.PackageRef
	Start, End int // byte span of the package token
	// Index is the custom index or registry URL the command names
	// (--index-url, --extra-index-url, --registry, ...), if any.
	Index string
	// Direct is the URL when the package is installed straight from a VCS
	// repository, a URL or a remote archive instead of a registry.
	Direct string
	// Tool is the command that installs it ("pip", "conda", "npm", ...);
	// empty for requirements blocks and manifests.
	Tool string
}

// installCommands are the commands that install the packages they name,
// read by commandInstalls, by their command words.
var installCommands = map[string]bool{"pip install": true, "pip3 install": true, "uv pip install": true,
	"uv add": true, "poetry add": true, "pipx install": true, "conda install": true, "mamba install": true,
	"micromamba install": true, "npm install": true, "npm i": true, "npm add": true, "yarn add": true,
	"yarn global add": true, "pnpm add": true, "pnpm install": true, "pnpm i": true, "bun add": true,
	"bun install": true, "bun i": true, "cargo add": true, "cargo install": true, "go get": true,
	"go install": true, "gem install": true, "bundle add": true}

// reInstall finds where an install command or a package runner may be
// (installCommands, and installRunners from the launch reader's tables,
// B373), with the manager's flags allowed before each word of its
// subcommand (npm --prefix /x exec, pip -q install, uv tool -q run, B417);
// ParseInstalls reads the words after the manager with managerCommands, as
// the launch reader does. The manager may be written in any case, with a
// path or a Windows extension (NPM, /usr/bin/npm, npm.cmd). A command ends
// at a word boundary, so a word that only starts with one (npm initialize,
// npm executes) names no package and npm init is not read as npm i (B416).
// Every command contains one of installHints in some case, so the (usual)
// text with none of them skips the expression.
var reInstall, installHints = installPattern()

// installPattern returns reInstall and installHints. A manager's
// subcommands are tried longest first, so that none stops at a shorter one.
// A command's hint is the longer of its manager and its last word (npm for
// npm i, get for go get).
func installPattern() (*regexp.Regexp, []string) {
	subs := map[string][]string{} // manager -> the words after it
	var hints []string
	for c := range iterConcat(maps.Keys(installCommands), maps.Keys(installRunners)) {
		name, rest, _ := strings.Cut(c, " ")
		subs[name] = append(subs[name], rest)
		hints = append(hints, slices.MaxFunc([]string{name, c[strings.LastIndexByte(c, ' ')+1:]}, func(a, b string) int { return len(a) - len(b) }))
	}
	const flags = `(?:[ \t]+[-+][^\s;&|]*(?:[ \t]+[^\s;&|+-][^\s;&|]*)?)*`
	// yarn workspace NAME may come before yarn's subcommand.
	const yarnFlags = `(?:[ \t]+(?:[-+][^\s;&|]*(?:[ \t]+[^\s;&|+-][^\s;&|]*)?|workspace[ \t]+[^\s;&|]+))*`
	manager := func(name string) string { return `(?i:` + regexp.QuoteMeta(name) + `(?:\.(?:exe|cmd|bat|ps1))?)` }
	var alts []string
	for _, name := range slices.Sorted(maps.Keys(subs)) {
		rests := slices.SortedFunc(slices.Values(subs[name]), func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) })
		if rests[0] == "" { // a runner of its own: npx reads its flags itself
			alts = append(alts, manager(name))
			continue
		}
		fl := flags
		if name == managerYarn {
			fl = yarnFlags
		}
		for i, r := range rests {
			rests[i] = strings.ReplaceAll(regexp.QuoteMeta(r), " ", fl+`[ \t]+`)
		}
		alts = append(alts, manager(name)+fl+`[ \t]+(?:`+strings.Join(rests, "|")+`)`)
	}
	re := regexp.MustCompile(`(?m)(?:^|[\s;&|(` + "`" + `$"'/\\])(?P<cmd>` + strings.Join(alts, "|") + `)\b`)
	slices.Sort(hints)
	return re, shortestHints(slices.Compact(hints))
}

// iterConcat yields the values of each sequence in turn.
func iterConcat[V any](seqs ...iter.Seq[V]) iter.Seq[V] {
	return func(yield func(V) bool) {
		for _, seq := range seqs {
			for v := range seq {
				if !yield(v) {
					return
				}
			}
		}
	}
}

// isInstallCommand reports an install command or a package runner, by its
// command words; isInstallStart reports the words a longer one starts with
// ("uv tool" for uv tool run). managerCommands reads them.
func isInstallCommand(c string) bool { return installCommands[c] || installRunners[c].eco != "" }

func isInstallStart(c string) bool { return installStarts[c] }

var installStarts = func() map[string]bool {
	m := map[string]bool{}
	for c := range iterConcat(maps.Keys(installCommands), maps.Keys(installRunners)) {
		if w := strings.Fields(c); len(w) > 2 {
			m[w[0]+" "+w[1]] = true
		}
	}
	return m
}()

// installCommandSpans returns where the words of each install command and
// runner reInstall finds in text start and end. A command inside the
// arguments of another (npm install foo and then pip install bar) is found
// too: the search goes on after the words of each command, not after its
// arguments.
func installCommandSpans(text string) [][2]int {
	var out [][2]int
	for pos := 0; pos < len(text); {
		m := reInstall.FindStringSubmatchIndex(text[pos:])
		if m == nil {
			break
		}
		out = append(out, [2]int{pos + m[2], pos + m[3]})
		pos += m[3]
	}
	return out
}

// installRunners are the package runners the launch reader knows, by their
// command words, single-spaced: each packageRunners entry with its
// subcommand words ("uv tool run"), and each managerRunners subcommand
// ("pnpm dlx") with the runner whose reading it gets. Two uv commands that
// launch no package are read here only (B414): uv tool install reads its
// arguments as uvx does, and uv run runs a program with the --with
// packages beside it.
var installRunners = func() map[string]packageRunner {
	m := make(map[string]packageRunner, len(packageRunners)+len(managerRunners)+2)
	for name, r := range packageRunners {
		m[strings.Join(append([]string{name}, r.sub...), " ")] = r
	}
	for cmd, name := range managerRunners {
		m[cmd] = packageRunners[name]
	}
	m["uv tool install"] = packageRunners["uvx"]
	m["uv run"] = uvRun
	return m
}()

// Flags whose next token is a value, not a package.
var flagValue = map[string]bool{"-r": true, "--requirement": true, "-c": true, "--constraint": true, "-e": true,
	"--editable": true, "-i": true, "--index-url": true, "--extra-index-url": true, "--default-index": true, "-f": true,
	"--find-links": true, "--target": true, "-t": true, "--prefix": true, "--python": true, "-p": true, "--registry": true,
	"--package": true}

// More value flags per ecosystem (pip's -v is "verbose"; gem's is a version).
var ecoFlagValue = map[string]map[string]bool{
	"conda":                  {"-n": true, "--name": true, "--channel": true, "--file": true},
	domain.EcosystemCratesIO: {"--git": true, "--path": true, "--vers": true, "--version": true, "-F": true, "--features": true, "--branch": true, "--tag": true, "--rev": true, flagIndex: true},
	"RubyGems":               {"-v": true, "--version": true, "-s": true, "--source": true},
	// uv add and uv pip install read --index as an index, as NAME=URL or URL
	// (B418); pip and pipx read it as --index-url, the long flag it abbreviates.
	domain.EcosystemPyPI: {flagIndex: true},
}

// indexURL is the URL an index flag's value names: uv's --index also takes
// NAME=URL, where NAME is the index's name (B418).
func indexURL(val string) string {
	if i := strings.Index(val, "://"); i > 0 {
		if _, u, ok := strings.Cut(val[:i], "="); ok {
			return u + val[i:]
		}
	}
	return val
}

// Flags that name the index or repository packages are fetched from.
var sourceFlag = map[string]bool{"-i": true, "--index-url": true, "--extra-index-url": true, "--default-index": true,
	"-f": true, "--find-links": true, "--registry": true, flagIndex: true, "-s": true, "--source": true, "-c": true, "--channel": true}

// quoteChars are the quotes around a word or a flag value in free text,
// backslash-escaped in a JSON string.
const quoteChars = `"'\`

// shortestHints leaves out every hint that contains another, since text
// that has it has the other too (npm covers "npm i" and pnpm).
func shortestHints(hints []string) []string {
	return slices.DeleteFunc(slices.Clone(hints), func(h string) bool {
		return slices.ContainsFunc(hints, func(o string) bool { return o != h && strings.Contains(h, o) })
	})
}

// ParseInstalls extracts packages from pip, uv, poetry, pipx, conda, npm,
// yarn, pnpm, bun, cargo, go and gem commands, from the package runners the
// launch reader knows (npx, bunx, pnpx, uvx, uv tool run, pipx run, npm
// exec, pnpm dlx, yarn dlx, bun x), from uv tool install and the --with
// packages of uv run, from requirements blocks in code
// fences, and from package.json and pyproject dependency lists. Local paths
// are skipped; URLs and VCS references are returned with Direct set and the
// name taken from the URL.
//
// The text is read as it is written and as a JSON decoder reads it
// (jsonReadings, B566): a tool call's raw arguments can separate the words
// of a command with an escaped tab or space, or spell them with escaped
// letters, and the tool runs what they decode to. The spans of what a
// decoded reading finds are the bytes it was written as.
func ParseInstalls(text string) []Install {
	out := parseInstalls(blankSpaces(text))
	for _, r := range jsonReadings(text) {
		for _, in := range parseInstalls(blankSpaces(r.text)) {
			in.Start, in.End = r.source(in.Start), r.source(in.End)
			out = append(out, in)
		}
	}
	return dedupInstalls(out)
}

// parseInstalls is ParseInstalls on one reading of the text.
func parseInstalls(text string) []Install {
	hasHint := func(text string) bool {
		return slices.ContainsFunc(installHints, func(h string) bool { return strings.Contains(text, h) })
	}
	var out []Install
	var cmds [][2]int
	if hasHint(text) || hasHint(strings.ToLower(text)) {
		cmds = installCommandSpans(text)
	}
	line := -1 // where the line of the last command ends: a newline, ";", "&" or "|"
	for k, c := range cmds {
		raw := strings.Fields(text[c[0]:c[1]])[0]
		tool := CommandName(raw) // NPM, npm.cmd
		base := c[0] + len(raw)
		// The first command of a line reads to its end; a command inside its
		// arguments reads to the end of the next one's words, so no word is
		// read more than three times.
		end := line
		if c[1] > line {
			line = commandEnd(text, c[1])
			end = line
		} else if k+1 < len(cmds) && cmds[k+1][1] < line {
			end = cmds[k+1][1]
		}
		args := text[base:end] // the manager's flags, its subcommand and its arguments
		// Stop at the end of inline code or a shell comment.
		if i := strings.IndexAny(args, "`#"); i >= 0 && !strings.HasPrefix(args[i:], "#egg=") {
			args = args[:i]
		}
		if i := strings.Index(args, `\n`); i >= 0 { // escaped newline inside a JSON string
			args = args[:i]
		}
		// Quotes, sentence punctuation and the closing punctuation of a JSON
		// tool-call argument (of each level, in a JSON string decoded twice)
		// are not part of a word; ends[i] is where word i ends in text.
		toks := argSpans(args)
		words, ends := make([]string, len(toks)), make([]int, len(toks))
		for i, tok := range toks {
			raw := args[tok[0]:tok[1]]
			words[i] = strings.TrimRight(strings.TrimLeft(raw, quoteChars), quoteChars+"}),.:")
			ends[i] = base + tok[0] + strings.Index(raw, words[i]) + len(words[i])
		}
		// addAt records the package spec val, which ends at byte end of
		// text; add the one that ends word i.
		addAt := func(end int, val string, ref domain.PackageRef, src string) {
			out = append(out, Install{Ref: ref, Start: end - len(val), End: end, Direct: src, Tool: tool})
		}
		add := func(i int, val string, ref domain.PackageRef, src string) { addAt(ends[i], val, ref, src) }
		// read records the installs of one reading of the command, the words
		// from start: by r for a package runner, else as tool's install
		// command; the index and repository it names go to its own installs.
		// The readings of one runner share what they have read (seen, B419).
		seen := map[string]map[[2]int]bool{}
		read := func(start int, name string, r packageRunner, runner bool) {
			first := len(out)
			index, direct := "", ""
			at := func(i int, val string, ref domain.PackageRef, src string) { add(start+i, val, ref, src) }
			if !runner {
				index, direct = commandInstalls(tool, words[start:], at)
			} else {
				if seen[name] == nil {
					seen[name] = map[[2]int]bool{}
				}
				r.readOnce(words[start:], &runnerSeen{base: start, at: seen[name]}, func(i int, flag, val string, kind runnerArg) bool {
					val = strings.TrimLeft(val, quoteChars) // --package="pkg"
					switch kind {
					case argValue:
						if sourceFlag[flag] && strings.Contains(val, "://") {
							index = indexURL(val)
						}
					case argWith:
						end := ends[start+i] - len(val)
						withSpecs(val, func(off int, spec string) {
							if ref, src, ok := parsePackage(r.eco, spec); ok {
								addAt(end+off+len(spec), spec, ref, src)
							}
						})
					default:
						for _, spec := range r.specs(val) { // each package a create command may run
							if ref, src, ok := parsePackage(r.eco, spec); ok {
								at(i, val, ref, src)
							}
						}
					}
					return true
				})
			}
			for i := first; i < len(out); i++ {
				if out[i].Direct == "" {
					out[i].Index, out[i].Direct = index, direct
				}
			}
		}
		if r, ok := installRunners[tool]; ok { // npx reads its own flags
			read(0, tool, r, true)
			continue
		}
		// Each reading of the manager's flags that starts a command
		// (managerCommands, B417); the first install command reads every
		// word after it, so a later one would add nothing.
		installed := false
		for c, at := range managerCommands(tool, words, isInstallCommand, isInstallStart) {
			if r, ok := installRunners[c]; ok {
				read(at, c, r, true)
			} else if !installed {
				installed = true
				read(at, "", packageRunner{}, false)
			}
		}
	}
	out = dedupInstalls(out)
	if strings.Contains(text, "ependencies") {
		out = packageJSONDeps(text, out)
	}
	if strings.Contains(text, "ependencies") || strings.Contains(text, "requires") {
		out = pyprojectDeps(text, out)
	}
	if strings.Contains(text, "```") || strings.Contains(text, "~~~") {
		out = requirementBlocks(text, out)
	}
	return out
}

// commandEnd returns where the command line that goes on at from ends: at
// a newline, or at ";", "&" or "|" outside a quoted word, as the shell reads
// it (--with "pkg; python_version > '3'" is one word, B414 audit). A quote
// opens a word at its start or after a flag's "=", and may be
// backslash-escaped in a JSON string; one not closed on its line is text.
func commandEnd(text string, from int) int {
	nl := strings.IndexByte(text[from:], '\n')
	if nl < 0 {
		nl = len(text)
	} else {
		nl += from
	}
	opens := func(i int) bool { return i == from || strings.IndexByte(" \t=", text[i-1]) >= 0 }
	for i := from; i < nl; i++ {
		switch c := text[i]; c {
		case ';', '&', '|':
			return i
		case '"', '\'':
			if opens(i) || text[i-1] == '\\' && opens(i-1) {
				if j := strings.IndexByte(text[i+1:nl], c); j >= 0 {
					i += 1 + j
				}
			}
		}
	}
	return nl
}

// dedupInstalls drops an install read twice, by two readings of one
// command or by a command and one inside its arguments: the same package at
// the same place.
func dedupInstalls(out []Install) []Install {
	type key struct {
		ref        domain.PackageRef
		start, end int
	}
	seen := make(map[key]bool, len(out))
	return slices.DeleteFunc(out, func(in Install) bool {
		k := key{in.Ref, in.Start, in.End}
		if seen[k] {
			return true
		}
		seen[k] = true
		return false
	})
}

// argSpans splits the arguments of a command into words at spaces and tabs,
// as wordSpans does, except that a quote that opens a word or a flag's value
// ("a, b", --with='a, b', or \"a, b\" in a JSON string) runs to its closing
// quote, as the shell reads it, so a quoted value with a space in it does
// not shift the words after it (B414). An apostrophe inside a word, and a
// quote that is not closed, are read as text.
func argSpans(args string) [][2]int {
	toks := wordSpans(args, spaceBreaks)
	out := toks[:0]
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if q := openQuote(args[t[0]:t[1]]); q != "" {
			after := t[0] + strings.Index(args[t[0]:t[1]], q) + len(q)
			if c := strings.Index(args[after:], q); c >= 0 {
				for end := after + c; i+1 < len(toks) && toks[i+1][0] < end; i++ {
					t[1] = toks[i+1][1]
				}
			}
		}
		out = append(out, t)
	}
	return out
}

// openQuote returns the quote that opens word, at its start or right after
// a flag's "=" (\" or \' when it is backslash-escaped in a JSON string); ""
// when none does.
func openQuote(word string) string {
	if _, v, ok := strings.Cut(word, "="); ok && strings.HasPrefix(word, "-") {
		word = v
	}
	for _, q := range []string{`\"`, `\'`, `"`, `'`} {
		if strings.HasPrefix(word, q) {
			return q
		}
	}
	return ""
}

// commandInstalls reads the words after an install command (pip install,
// npm install, cargo add, ...): every word that is not a flag or a flag's
// value is a package, given to add. It returns the index the command names
// and the repository of cargo --git.
func commandInstalls(tool string, words []string, add func(i int, val string, ref domain.PackageRef, src string)) (index, direct string) {
	eco, flags := domain.EcosystemPyPI, map[string]bool(nil)
	switch tool {
	case "npm", "yarn", "pnpm", "bun":
		eco = domain.EcosystemNPM
	case "conda", "mamba", "micromamba":
		flags = ecoFlagValue["conda"] // conda-forge names mirror PyPI for the packages Cigua tracks
	case "cargo":
		eco = domain.EcosystemCratesIO
	case "go":
		eco = "Go"
	case "gem", "bundle":
		eco = "RubyGems"
	}
	if flags == nil {
		flags = ecoFlagValue[eco]
	}
	for i := 0; i < len(words); i++ {
		if !strings.HasPrefix(words[i], "-") {
			if ref, src, ok := parsePackage(eco, words[i]); ok {
				add(i, words[i], ref, src)
			}
			continue
		}
		flag, val, eq := strings.Cut(words[i], "=")
		if !eq {
			if !flagValue[flag] && !flags[flag] || i+1 >= len(words) {
				continue // a flag without a value
			}
			i++
			val = words[i]
		}
		val = strings.TrimLeft(val, quoteChars) // --index-url="URL"
		switch {
		case flag == "--git":
			direct = val
		case sourceFlag[flag] && strings.Contains(val, "://"):
			index = indexURL(val)
		}
	}
	return index, direct
}

// package.json dependency objects. Quotes may be backslash-escaped (a file
// written through a JSON tool-call argument).
var (
	reJSONPair = regexp.MustCompile(`\\?"([^"\\\n]+)\\?"(?:\s|\\n|\\t)*:(?:\s|\\n|\\t)*\\?"([^"\\\n]*)\\?"`)
)

func packageJSONDeps(text string, out []Install) []Install {
	for pos := 0; ; {
		i := strings.Index(text[pos:], `ependencies`)
		if i < 0 {
			return out
		}
		pos += i + len(`ependencies`)
		// "<key>": { ... } with optional escaping and whitespace.
		p := skipJSONSpace(text, strings.TrimLeft(text[pos:], `\"`), pos)
		if p >= len(text) || text[p] != ':' {
			continue
		}
		p = skipJSONSpace(text, text[p+1:], p+1)
		if p >= len(text) || text[p] != '{' {
			continue
		}
		end := strings.IndexAny(text[p+1:], "{}")
		if end < 0 {
			return out
		}
		if text[p+1+end] != '}' {
			continue
		}
		body, base := text[p+1:p+1+end], p+1
		pos = p + 1 + end
		for _, m := range reJSONPair.FindAllStringSubmatchIndex(body, -1) {
			name, ver := body[m[2]:m[3]], body[m[4]:m[5]]
			in := Install{Ref: domain.PackageRef{Ecosystem: "npm", Name: name}, Start: base + m[2], End: base + m[3]}
			if !reNpmName.MatchString(name) {
				continue
			}
			switch {
			case strings.Contains(ver, "://") || strings.HasPrefix(ver, "git+") || strings.HasPrefix(ver, "github:"):
				in.Direct = strings.Replace(ver, "github:", "https://github.com/", 1)
			case ver != "" && isExactVersion(ver):
				in.Ref.Version = ver
			}
			out = append(out, in)
		}
	}
}

// skipJSONSpace returns the offset in text of the first byte of rest (which
// starts at off) that is not whitespace or an escaped \n / \t.
func skipJSONSpace(text, rest string, off int) int {
	off += len(text[off:]) - len(rest)
	for off < len(text) {
		switch {
		case asciiSpace(text[off]):
			off++
		case text[off] == '\\' && off+1 < len(text) && (text[off+1] == 'n' || text[off+1] == 't' || text[off+1] == 'r'):
			off += 2
		default:
			return off
		}
	}
	return off
}

// pyproject.toml / setup.py dependency arrays and Poetry dependency tables.
var (
	reDepArray    = regexp.MustCompile(`(?m)(?:^|[\s,(])(?:dependencies|requires|install_requires)\s*=\s*\[`)
	reQuoted      = regexp.MustCompile(`["']([^"'\n]+)["']`)
	rePoetryTable = regexp.MustCompile(`(?m)^[ \t]*\[tool\.poetry\.(?:[A-Za-z0-9_.-]+\.)?dependencies\][ \t]*\r?\n((?:[ \t]*[^\[\s][^\n]*\n?|[ \t]*\r?\n)*)`)
	rePoetryLine  = regexp.MustCompile(`(?m)^[ \t]*([A-Za-z0-9][A-Za-z0-9._-]*)[ \t]*=`)
)

func pyprojectDeps(text string, out []Install) []Install {
	for _, m := range reDepArray.FindAllStringIndex(text, -1) {
		// The array ends at the first "]" outside quotes (extras such as
		// "requests[socks]" contain brackets).
		start, end, quote := m[1], -1, byte(0)
		for i := start; i < len(text) && i-start < 64<<10; i++ {
			c := text[i]
			switch {
			case quote != 0:
				if c == quote {
					quote = 0
				}
			case c == '"' || c == '\'':
				quote = c
			case c == ']':
				end = i
			}
			if end >= 0 {
				break
			}
		}
		if end < 0 {
			continue
		}
		body := text[start:end]
		for _, q := range reQuoted.FindAllStringSubmatchIndex(body, -1) {
			if in, ok := parseRequirement(body[q[2]:q[3]], start+q[2]); ok {
				out = append(out, in)
			}
		}
	}
	for _, m := range rePoetryTable.FindAllStringSubmatchIndex(text, -1) {
		body, base := text[m[2]:m[3]], m[2]
		for _, l := range rePoetryLine.FindAllStringSubmatchIndex(body, -1) {
			if name := body[l[2]:l[3]]; name != "python" {
				out = append(out, Install{Ref: domain.PackageRef{Ecosystem: domain.EcosystemPyPI, Name: name}, Start: base + l[2], End: base + l[3]})
			}
		}
	}
	return out
}

// reRequirement is one requirements.txt line: a name, optional extras,
// optional version constraints, optional environment marker.
var reRequirement = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)[ \t]*(?:\[[^\]]*\])?[ \t]*` +
	`((?:===|==|>=|<=|~=|!=|<|>)[ \t]*[A-Za-z0-9.*+!_-]+(?:[ \t]*,[ \t]*(?:===|==|>=|<=|~=|!=|<|>)[ \t]*[A-Za-z0-9.*+!_-]+)*)?[ \t]*(?:;.*)?$`)

// parseRequirement parses one requirement specifier that starts at byte off.
// "name @ url" (PEP 508 direct reference) sets Direct.
func parseRequirement(line string, off int) (Install, bool) {
	if name, src, ok := strings.Cut(line, "@"); ok && strings.Contains(src, "://") {
		name = strings.TrimSpace(name)
		if rePyName.MatchString(name) && !strings.ContainsAny(name, "<>=!~;, ") {
			return Install{Ref: domain.PackageRef{Ecosystem: domain.EcosystemPyPI, Name: name}, Start: off, End: off + len(line), Direct: strings.TrimSpace(src)}, true
		}
		return Install{}, false
	}
	m := reRequirement.FindStringSubmatch(line)
	if m == nil {
		return Install{}, false
	}
	in := Install{Ref: domain.PackageRef{Ecosystem: "PyPI", Name: m[1]}, Start: off, End: off + len(m[1])}
	if v, ok := strings.CutPrefix(m[2], "=="); ok && !strings.ContainsAny(v, ",*") {
		in.Ref.Version = strings.TrimSpace(strings.TrimPrefix(v, "="))
	}
	return in, true
}

// requirementBlocks parses fenced code blocks that are requirements files.
// A block qualifies when every line is a requirement, an option or a
// comment, and either the text just before the fence (or its info string)
// says "requirements" or at least one line pins or bounds a version. A fence
// of bare words with no such context could be anything and is skipped.
func requirementBlocks(text string, out []Install) []Install {
	var block []lineSpan
	open, info, fenceAt := "", "", 0
	for pos := 0; pos < len(text); {
		end := strings.IndexByte(text[pos:], '\n')
		if end < 0 {
			end = len(text)
		} else {
			end += pos
		}
		l := strings.TrimSpace(text[pos:end])
		switch {
		case open == "" && (strings.HasPrefix(l, "```") || strings.HasPrefix(l, "~~~")):
			open, info, fenceAt = l[:3], strings.ToLower(strings.TrimSpace(strings.TrimLeft(l, "`~"))), pos
			block = block[:0]
		case open != "" && strings.HasPrefix(l, open):
			out = requirementBlock(text, block, info, fenceAt, out)
			open = ""
		case open != "":
			block = append(block, lineSpan{pos, end})
		}
		pos = end + 1
	}
	return out
}

type lineSpan struct{ start, end int }

func requirementBlock(text string, block []lineSpan, info string, fenceAt int, out []Install) []Install {
	switch info {
	case "", "txt", "text", "plaintext", "requirements", "requirements.txt", "pip-requirements", "pip":
	default:
		return out
	}
	named := strings.Contains(info, "requirements") || strings.Contains(info, "pip")
	if !named {
		before := text[max(0, fenceAt-160):fenceAt]
		named = containsFoldASCII(before, "requirements") || containsFoldASCII(before, "constraints.txt")
	}
	var found []Install
	index, versioned := "", false
	for _, ln := range block {
		raw := text[ln.start:ln.end]
		l := raw
		if i := strings.Index(l, " #"); i >= 0 {
			l = l[:i]
		}
		lead := len(l) - len(strings.TrimLeft(l, " \t"))
		l = strings.TrimSpace(l)
		switch {
		case l == "" || strings.HasPrefix(l, "#"):
			continue
		case strings.HasPrefix(l, "-"):
			// Options: -r other.txt, --index-url URL, --extra-index-url=URL ...
			name, val := l, ""
			if i := strings.IndexAny(l, " \t="); i >= 0 { // --index-url=URL, --index NAME=URL
				name, val = l[:i], strings.TrimSpace(l[i+1:])
			}
			if sourceFlag[name] && strings.Contains(val, "://") {
				index = indexURL(val)
			}
			continue
		}
		in, ok := parseRequirement(l, ln.start+lead)
		if !ok {
			return out // not a requirements file
		}
		versioned = versioned || in.Ref.Version != "" || strings.ContainsAny(l, "<>=~")
		found = append(found, in)
	}
	if !named && !versioned {
		return out
	}
	for _, in := range found {
		if in.Direct == "" {
			in.Index = index
		}
		out = append(out, in)
	}
	return out
}

var (
	rePyName    = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?(?:\s*(?:==|===)\s*([A-Za-z0-9.+!_-]+))?(?:[<>=!~;,].*)?$`)
	reNpmName   = regexp.MustCompile(`^((?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*)(?:@([A-Za-z0-9.+_^~<>=-]+))?$`)
	reCrateName = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9_-]*)(?:@([A-Za-z0-9.+_^~<>=-]+))?$`)
	reGoModule  = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9-]*(?:\.[A-Za-z0-9-]+)+(?:/[A-Za-z0-9._~-]+)+)(?:@([A-Za-z0-9.+_-]+))?$`)
	reGemName   = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(?::([A-Za-z0-9.+_-]+))?$`)
	reURLName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

// parsePackage parses one install argument. src is the URL for a direct
// (VCS, URL or remote archive) install; local paths and files are skipped.
func parsePackage(eco, word string) (ref domain.PackageRef, src string, ok bool) {
	if eco == domain.EcosystemPyPI { // a requirement's environment marker: "evil; python_version > '3'"
		word, _, _ = strings.Cut(word, ";")
	}
	if strings.ContainsAny(word, " \t") { // a quoted spec: "evil >= 1.0", "evil@ 1" (B414 audit)
		word = strings.Join(strings.Fields(word), "")
	}
	if word == "" || strings.HasPrefix(word, ".") || strings.HasPrefix(word, "/") || strings.HasPrefix(word, "~") {
		return ref, "", false
	}
	if strings.Contains(word, "://") || strings.HasPrefix(word, "git+") || strings.HasPrefix(word, "github:") {
		src = strings.Replace(word, "github:", "https://github.com/", 1)
		name := nameFromURL(src)
		if name == "" {
			return ref, "", false
		}
		return domain.PackageRef{Ecosystem: eco, Name: name}, src, true
	}
	if strings.HasSuffix(word, ".whl") || strings.HasSuffix(word, ".txt") || strings.HasSuffix(word, ".tgz") || strings.HasSuffix(word, ".tar.gz") {
		return ref, "", false
	}
	pick := func(re *regexp.Regexp) (domain.PackageRef, string, bool) {
		m := re.FindStringSubmatch(word)
		if m == nil {
			return ref, "", false
		}
		v := m[2]
		if v != "" && !isExactVersion(strings.TrimPrefix(v, "v")) {
			v = ""
		}
		return domain.PackageRef{Ecosystem: eco, Name: m[1], Version: v}, "", true
	}
	switch eco {
	case "npm":
		return pick(reNpmName)
	case "crates.io":
		return pick(reCrateName)
	case "Go":
		return pick(reGoModule)
	case "RubyGems":
		return pick(reGemName)
	}
	if strings.Contains(word, "/") {
		return ref, "", false
	}
	if plainPyName(word) {
		return domain.PackageRef{Ecosystem: eco, Name: word}, "", true
	}
	m := rePyName.FindStringSubmatch(word)
	if m == nil {
		return ref, "", false
	}
	return domain.PackageRef{Ecosystem: eco, Name: m[1], Version: m[2]}, "", true
}

// plainPyName is the common case of rePyName (a bare name), without the
// regular expression.
func plainPyName(w string) bool {
	for i := 0; i < len(w); i++ {
		c := w[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && (i == 0 || (c != '-' && c != '_' && c != '.')) {
			return false
		}
	}
	return w != ""
}

// nameFromURL takes the package name a direct install will most likely
// provide: "#egg=name", else the last path segment without its VCS suffix,
// revision, archive extension and version.
func nameFromURL(src string) string {
	if i := strings.Index(src, "#egg="); i >= 0 {
		name, _, _ := strings.Cut(src[i+5:], "&")
		if reURLName.MatchString(name) {
			return name
		}
	}
	src, _, _ = strings.Cut(src, "#")
	src, _, _ = strings.Cut(src, "?")
	seg := src[strings.LastIndexByte(src, '/')+1:]
	if at := strings.IndexByte(seg, '@'); at > 0 {
		seg = seg[:at] // repo.git@revision
	}
	for _, ext := range []string{".git", ".tar.gz", ".tgz", ".zip", ".whl", ".tar.bz2"} {
		seg = strings.TrimSuffix(seg, ext)
	}
	// name-1.2.3 or name-1.2.3-py3-none-any
	for i := 0; i+1 < len(seg); i++ {
		if seg[i] == '-' && seg[i+1] >= '0' && seg[i+1] <= '9' {
			seg = seg[:i]
			break
		}
	}
	if !reURLName.MatchString(seg) {
		return ""
	}
	return seg
}

func isExactVersion(v string) bool {
	return v != "" && v[0] >= '0' && v[0] <= '9' && !strings.ContainsAny(v, "^~<>= ")
}
