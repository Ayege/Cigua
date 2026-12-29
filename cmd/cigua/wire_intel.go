package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/intel"
	"github.com/ayege/cigua/adapters/outbound/inventory"
	"github.com/ayege/cigua/adapters/outbound/store"
	"github.com/ayege/cigua/adapters/outbound/sys"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

func init() { registry = append(registry, intelCommands) }

func intelCommands() []cli.Command {
	return []cli.Command{
		{Name: "intel sync", Summary: "refresh the threat-intel cache (OSV: vulnerable and malicious AI packages, MCP servers; --names: registry name lists; --indicators: known malicious skills)", Run: runIntelSync},
		{Name: "intel list", Summary: "list cached advisories", Run: runIntelList},
	}
}

// defaultIntelDir is $CIGUA_INTEL_DIR, else <user cache dir>/cigua/intel.
func defaultIntelDir(env *cli.Env) string {
	if d := env.Getenv("CIGUA_INTEL_DIR"); d != "" {
		return d
	}
	if d, err := os.UserCacheDir(); err == nil {
		return filepath.Join(d, "cigua", "intel")
	}
	return filepath.Join(".cigua", "intel")
}

func runIntelSync(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "intel sync")
	var paths cli.StringList
	fs.Var(&paths, "path", "also sync the packages and MCP servers found in the source tree `DIR` (repeatable)")
	dir := fs.String("dir", defaultIntelDir(env), "cache `DIR`")
	osvURL := fs.String("osv-url", intel.DefaultOSVURL, "OSV API base `URL` (mirror or proxy)")
	noWatch := fs.Bool("no-watchlist", false, "skip the built-in AI package watchlist (catalog/ai-packages.yaml)")
	report := fs.String("report", "", "write new and updated advisories as Markdown to `FILE`")
	timeout := fs.Duration("timeout", 5*time.Minute, "overall timeout")
	names := fs.String("names", "", "also sync the registry name lists of `ECOSYSTEMS` for the hallucinated-package check (CG-CODE-004): all, or a list of pypi,npm (large downloads: ~40 MB and ~25 MB)")
	pypiNames := fs.String("pypi-names-url", intel.DefaultPyPINamesURL, "PyPI Simple API (PEP 691) `URL` or mirror")
	npmNames := fs.String("npm-names-url", intel.DefaultNPMNamesURL, "registry metadata `URL` of the all-the-package-names npm package, or a mirror")
	var nameLists cli.StringList
	fs.Var(&nameLists, "names-list", "`ECOSYSTEM=PATH_OR_URL`: a newline-separated name list for any ecosystem (mirror or air-gapped copy; repeatable)")
	namesMin := fs.Int("names-min", 0, "smallest name list accepted (default: 300000 for PyPI, 1000000 for npm, 1000 for --names-list)")
	var ind indicatorFlags
	ind.register(fs)
	if err := cli.ParseFlags(fs, args); err != nil {
		return 2
	}
	indicatorSync, err := ind.sync(env, *dir)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	sources, err := nameSources(*names, *pypiNames, *npmNames, nameLists, *namesMin)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	var pkgs []domain.PackageRef
	if !*noWatch {
		pkgs = append(pkgs, catalog.AIPackages()...)
	}
	for _, p := range paths {
		as, err := (&inventory.Filesystem{Root: p, Watch: catalog.AIPackages()}).Discover(ctx)
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		pkgs = append(pkgs, app.PackagesOf(as)...)
	}
	if len(pkgs) == 0 && len(sources) == 0 && indicatorSync == nil {
		fmt.Fprintln(env.Err, "nothing to sync: no watchlist and no packages found")
		return 2
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	if len(sources) > 0 {
		// Name lists never block the advisory sync: a failed source keeps
		// its previous snapshot and is reported.
		res, err := (&intel.NameSyncer{Dir: *dir, UserAgent: "cigua/" + env.Version}).Sync(ctx, sources)
		for _, r := range res {
			fmt.Fprintf(env.Out, "names: %s %d (previous %d)\n", r.Ecosystem, r.Names, r.Previous)
		}
		if err != nil {
			fmt.Fprintln(env.Err, "names:", err)
		}
	}
	// A refused feed does not stop the advisories either, but the exit status
	// says that not everything asked for is fresh.
	code := 0
	if indicatorSync != nil && !syncIndicators(ctx, env, indicatorSync) {
		code = 2
	}
	if len(pkgs) == 0 {
		return code
	}
	cache := &store.Advisories{Dir: *dir}
	src := &intel.OSV{BaseURL: *osvURL, Cache: cache, UserAgent: "cigua/" + env.Version}
	rep, err := (&app.SyncIntel{Source: src, Store: cache}).Sync(ctx, pkgs)
	if err != nil {
		fmt.Fprintln(env.Err, "intel sync:", err)
		return 2
	}
	fmt.Fprintf(env.Out, "%d packages checked; %d advisories cached in %s (%d new, %d updated)\n",
		rep.Packages, rep.Total, *dir, len(rep.New), len(rep.Updated))
	if len(rep.New) > 0 {
		fmt.Fprintln(env.Out)
		writeAdvisories(env.Out, rep.New, 25)
	}
	if *report != "" {
		if err := os.WriteFile(*report, []byte(intelMarkdown(rep, sys.Clock{}.Now())), 0o644); err != nil { // #nosec G306 -- public advisory data
			fmt.Fprintln(env.Err, err)
			return 2
		}
	}
	return code
}

// nameSources builds the registry name-list sources from the flags.
func nameSources(names, pypiURL, npmURL string, lists []string, minNames int) ([]intel.NameSource, error) {
	var out []intel.NameSource
	for _, n := range strings.Split(names, ",") {
		switch n = strings.ToLower(strings.TrimSpace(n)); n {
		case "":
		case "all":
			out = append(out, intel.NameSource{Ecosystem: "PyPI", URL: pypiURL, Format: "pypi-simple", MinNames: 300_000},
				intel.NameSource{Ecosystem: "npm", URL: npmURL, Format: "npm-all-names", MinNames: 1_000_000})
		case "pypi":
			out = append(out, intel.NameSource{Ecosystem: "PyPI", URL: pypiURL, Format: "pypi-simple", MinNames: 300_000})
		case "npm":
			out = append(out, intel.NameSource{Ecosystem: "npm", URL: npmURL, Format: "npm-all-names", MinNames: 1_000_000})
		default:
			return nil, fmt.Errorf("--names: unknown registry %q (use all, pypi, npm, or --names-list)", n)
		}
	}
	for _, l := range lists {
		eco, src, ok := strings.Cut(l, "=")
		if !ok || eco == "" || src == "" {
			return nil, fmt.Errorf("--names-list wants ECOSYSTEM=PATH_OR_URL, got %q", l)
		}
		out = append(out, intel.NameSource{Ecosystem: eco, URL: src, Format: "lines"})
	}
	if minNames > 0 {
		for i := range out {
			out[i].MinNames = minNames
		}
	}
	return out, nil
}

func runIntelList(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "intel list")
	dir := fs.String("dir", defaultIntelDir(env), "cache `DIR`")
	pkg := fs.String("package", "", "only advisories for this package `NAME`")
	minSev := fs.String("min-severity", "info", "lowest `SEVERITY` to list")
	malicious := fs.Bool("malicious", false, "only malicious-package reports")
	if err := cli.ParseFlags(fs, args); err != nil {
		return 2
	}
	floor, err := domain.ParseSeverity(*minSev)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	cache := &store.Advisories{Dir: *dir}
	all, err := cache.List(ctx)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	var out []domain.Advisory
	for _, a := range all {
		if a.Severity < floor || (*malicious && !a.Malicious) || (*pkg != "" && !affectsName(a, *pkg)) {
			continue
		}
		out = append(out, a)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		return out[i].ID < out[j].ID
	})
	writeAdvisories(env.Out, out, 0)
	updated := "never"
	if u := cache.Updated(); !u.IsZero() {
		updated = u.Format(time.RFC3339)
	}
	fmt.Fprintln(env.Out)
	if l := indicatorLine(ctx, *dir, sys.Clock{}.Now()); l != "" {
		fmt.Fprintln(env.Out, l)
	}
	fmt.Fprintf(env.Out, "%d of %d cached advisories (last sync %s)\n", len(out), len(all), updated)
	return 0
}

func affectsName(a domain.Advisory, name string) bool {
	for _, ap := range a.Affected {
		if domain.PackageKey(ap.Ecosystem, ap.Name) == domain.PackageKey(ap.Ecosystem, name) {
			return true
		}
	}
	return false
}

func packagesLabel(a domain.Advisory) string {
	seen := map[string]bool{}
	var names []string
	for _, ap := range a.Affected {
		k := ap.Ecosystem + ":" + ap.Name
		if !seen[k] {
			seen[k] = true
			names = append(names, k)
		}
	}
	if len(names) > 3 {
		names = append(names[:3], fmt.Sprintf("+%d", len(names)-3))
	}
	return strings.Join(names, ", ")
}

func writeAdvisories(w io.Writer, advs []domain.Advisory, limit int) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSEVERITY\tKIND\tPACKAGES\tSUMMARY")
	for i, a := range advs {
		if limit > 0 && i == limit {
			fmt.Fprintf(tw, "... %d more\t\t\t\t\n", len(advs)-limit)
			break
		}
		kind := "vulnerability"
		if a.Malicious {
			kind = "MALICIOUS"
		}
		sum := a.Summary
		if len(sum) > 70 {
			sum = sum[:70] + "..."
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", a.ID, a.Severity, kind, packagesLabel(a), sum)
	}
	_ = tw.Flush()
}

// intelMarkdown is the report the scheduled intel workflow posts as an issue.
func intelMarkdown(rep app.IntelReport, now time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Cigua threat intel: %s\n\n", now.Format(time.DateOnly))
	fmt.Fprintf(&b, "%d packages checked, %d advisories cached: **%d new**, %d updated.\n", rep.Packages, rep.Total, len(rep.New), len(rep.Updated))
	for _, sec := range []struct {
		title string
		advs  []domain.Advisory
	}{{"New", rep.New}, {"Updated", rep.Updated}} {
		if len(sec.advs) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n## %s\n\n| Advisory | Severity | Kind | Packages | Summary |\n|---|---|---|---|---|\n", sec.title)
		for _, a := range sec.advs {
			kind := "vulnerability"
			if a.Malicious {
				kind = "**malicious**"
			}
			sum := strings.NewReplacer("|", "\\|", "\n", " ").Replace(a.Summary)
			fmt.Fprintf(&b, "| [%s](https://osv.dev/vulnerability/%s) | %s | %s | %s | %s |\n", a.ID, a.ID, a.Severity, kind, packagesLabel(a), sum)
		}
	}
	return b.String()
}
