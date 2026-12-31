package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/attest"
	"github.com/ayege/cigua/adapters/outbound/opa"
	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/conformance/verify"
	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
	"github.com/ayege/cigua/internal/wiring"
)

func init() { registry = append(registry, coreCommands) }

func coreCommands() []cli.Command {
	return []cli.Command{
		{Name: "version", Summary: "print the version", Run: func(_ context.Context, env *cli.Env, _ []string) int {
			fmt.Fprintf(env.Out, "cigua %s%s\n", env.Version, buildCommit())
			return 0
		}},
		{Name: "catalog", Summary: "list detection ids (OWASP / ATLAS / OCSF mappings)", Run: runCatalog},
		{Name: "policy test", Summary: "run Rego unit tests (bundle + --policy-dir) and report rule coverage", Run: runPolicyTest},
		{Name: "policy sign", Summary: "sign a policy directory: write bundle.dsse over the digest of every file (ADR-0045)", Run: runPolicySign},
		{Name: "policy verify", Summary: "verify a policy directory against its bundle.dsse and compile it, as the guard loads it", Run: runPolicyVerify},
		{Name: "policy tool-digests", Summary: "print the approvedDefinitions entries of an AgentPolicy for a tool list (ADR-0083)", Run: runToolDigests},
		{Name: "plugin verify", Summary: "run the conformance kit against a Detector plugin", Run: runPluginVerify},
	}
}

func runCatalog(_ context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "catalog")
	asJSON := fs.Bool("json", false, "JSON output")
	if fs.Parse(args) != nil {
		return 2
	}
	entries := env.Catalog.All()
	if *asJSON {
		out := make([]map[string]any, 0, len(entries))
		for _, e := range entries {
			out = append(out, map[string]any{"id": e.ID, "title": e.Title, "category": e.Category,
				"severity": e.DefaultSeverity.String(), "ocsf_class": e.OCSFClass,
				"owasp_llm": e.OWASPLLM, "owasp_llm_2026": e.OWASPLLM2026, "owasp_agentic": e.OWASPAgentic, "atlas": e.ATLASIDs(), "atlas_version": e.ATLASVersion})
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Fprintln(env.Out, string(b))
		return 0
	}
	for _, e := range entries {
		std := strings.Join(slices.Concat(e.OWASPLLM, e.OWASPLLM2026, e.OWASPAgentic, e.ATLASIDs()), " ")
		fmt.Fprintf(env.Out, "%-11s %-9s %-16s %s  [%s]\n", e.ID, e.DefaultSeverity, e.Category, e.Title, std)
	}
	return 0
}

func runPolicyTest(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "policy test")
	var dirs cli.StringList
	fs.Var(&dirs, "policy-dir", "extra directory `DIR` of .rego files and tests (repeatable)")
	perFile := fs.Bool("coverage", false, "also print the coverage of each policy file")
	threshold := fs.Float64("threshold", 0, "fail when the policy lines covered are below this percentage (0 to 100)")
	if fs.Parse(args) != nil {
		return 2
	}
	if *threshold < 0 || *threshold > 100 {
		fmt.Fprintln(env.Err, "policy test: --threshold must be between 0 and 100")
		return 2
	}
	rep, err := opa.Test(ctx, dirs...)
	if err != nil {
		fmt.Fprintln(env.Err, "policy test:", err)
		return 2
	}
	failed := 0
	for _, r := range rep.Results {
		status := "PASS"
		if !r.Pass {
			status, failed = "FAIL", failed+1
		}
		line := status + " " + r.Package + "." + r.Name
		if r.Error != "" {
			line += " " + r.Error
		}
		fmt.Fprintln(env.Out, line)
	}
	fmt.Fprintf(env.Out, "%d tests, %d failed\n", len(rep.Results), failed)
	c := rep.Coverage
	if *perFile {
		for _, f := range c.Files {
			fmt.Fprintf(env.Out, "%6.2f%% %s (%d of %d lines)\n", f.Percent(), f.File, f.Covered, f.Total())
		}
	}
	fmt.Fprintf(env.Out, "coverage: %.2f%% of policy lines (%d of %d)\n", c.Percent(), c.Covered, c.Total())
	if failed > 0 {
		return 1
	}
	if c.Percent() < *threshold {
		fmt.Fprintf(env.Err, "policy test: coverage %.2f%% is below the threshold %g%%\n", c.Percent(), *threshold)
		return 1
	}
	return 0
}

// runPolicySign writes DIR/bundle.dsse: a DSSE envelope over the SHA-256 of
// every other file in DIR, signed with an ECDSA P-256 key (`cigua keygen`).
func runPolicySign(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "policy sign")
	key := fs.String("key", "", "private key PEM `FILE` (required)")
	dirs, err := cli.Parse(fs, args)
	if err != nil || len(dirs) != 1 || *key == "" {
		fmt.Fprintln(env.Err, "usage: cigua policy sign DIR --key signing.key")
		return 2
	}
	priv, err := loadPriv(*key)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	pd, err := attest.ReadPolicyDir(dirs[0])
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	st := attest.PolicyStatement(pd, time.Now().UTC().Truncate(time.Second))
	e, err := (&attest.Signer{Private: priv}).Sign(ctx, st)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	out := filepath.Join(dirs[0], attest.PolicyEnvelopeFile)
	if err := writeEnvelope(env, e, out); err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	fmt.Fprintf(env.Out, "signed %s (%d files, manifest sha256:%s) -> %s\n", dirs[0], len(pd.Files), st.Subjects[0].Digest["sha256"][:12], out)
	return 0
}

// runPolicyVerify checks DIR the way the guard loads it: the envelope
// verifies with a trusted key, the files match it, and the rules compile.
func runPolicyVerify(_ context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "policy verify")
	var keys cli.StringList
	fs.Var(&keys, "key", "trusted public key PEM `FILE` (repeatable, required)")
	dirs, err := cli.Parse(fs, args)
	if err != nil || len(dirs) != 1 || len(keys) == 0 {
		fmt.Fprintln(env.Err, "usage: cigua policy verify DIR --key signer.pub")
		return 2
	}
	trust := wiring.PolicyTrust{Keys: keys}
	if _, err := trust.Verifier(); err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	d, err := wiring.LoadPolicy(dirs, trust)
	if err != nil {
		fmt.Fprintf(env.Out, "FAIL %s: %v\n", dirs[0], err)
		return 1
	}
	b := d.Bundles()[0]
	fmt.Fprintf(env.Out, "OK %s: %d files signed by %s at %s (manifest %s); the rules compile\n",
		dirs[0], b.Files, b.Signer, b.SignedAt.UTC().Format(time.RFC3339), b.Digest)
	return 0
}

func runPluginVerify(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "plugin verify")
	endpoint := fs.String("endpoint", "", "plugin gRPC endpoint `HOST:PORT` (required)")
	kind := fs.String("kind", "detector", "plugin `KIND`: detector | extractor")
	transport := pluginrt.TransportFlags(fs, "")
	budget := fs.Duration("budget", 0, "p95 latency budget (default 50ms for detectors, 2s for extractors)")
	fixture := fs.String("fixture", "", "extractor only: sample `FILE` whose extracted text must contain --expect")
	fixtureType := fs.String("fixture-type", "", "extractor only: media `TYPE` of --fixture")
	expect := fs.String("expect", "", "extractor only: `TEXT` expected in the extraction of --fixture")
	index := fs.String("plugin-index", "", "plugin index `FILE` that says whether Cigua admits the plugin (default "+wiring.PluginIndexDefault+")")
	profile := fs.String("profile", "", "SecurityProfile YAML `FILE`: with spec.detectors.source: admitted, a detector Cigua does not admit is refused (exit 1); an extractor is labelled, not refused")
	if fs.Parse(args) != nil || *endpoint == "" || (*kind != "detector" && *kind != "extractor") {
		fmt.Fprintln(env.Err, "usage: cigua plugin verify --endpoint host:port [--kind detector|extractor]")
		return 2
	}
	prof, err := cli.LoadProfile(*profile)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	conn, err := pluginrt.Dial(transport(pluginrt.PluginSpec{Name: "plugin", Endpoint: *endpoint}))
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	defer conn.Close()
	var rep verify.Report
	if *kind == "extractor" {
		o := verify.ExtractorOptions{Budget: *budget}
		if *fixture != "" {
			data, rerr := os.ReadFile(*fixture)
			if rerr != nil || *fixtureType == "" || *expect == "" {
				fmt.Fprintln(env.Err, "--fixture needs a readable file, --fixture-type and --expect")
				return 2
			}
			o.Fixtures = []verify.MediaFixture{{Name: filepath.Base(*fixture), MediaType: *fixtureType, Data: data, Expect: *expect}}
		}
		rep, err = verify.Extractor(ctx, pluginv1.NewExtractorClient(conn), o)
	} else {
		b := *budget
		if b == 0 {
			b = 50 * time.Millisecond
		}
		rep, err = verify.Detector(ctx, pluginv1.NewDetectorClient(conn), env.Catalog, verify.Options{Budget: b})
	}
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	fmt.Fprintf(env.Out, "plugin %s %s\n", rep.Plugin, rep.Version)
	for _, c := range rep.Checks {
		s := "PASS"
		switch {
		case c.Warn:
			s = "WARN"
		case !c.Pass:
			s = "FAIL"
		}
		fmt.Fprintf(env.Out, "  %s %-40s %s\n", s, c.Name, c.Detail)
	}
	// The contract says the plugin works; admission says whether Cigua
	// stands behind it (ADR-0079). Only an admitted-only profile refuses,
	// and only a detector.
	pluginKind := pluginrt.KindDetector
	if *kind == "extractor" {
		pluginKind = pluginrt.KindExtractor
	}
	line, refused, err := wiring.Admission(*index, prof, pluginKind, rep.Plugin, rep.Version)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	fmt.Fprintln(env.Out, "ADMISSION: "+line)
	if !rep.Passed() {
		fmt.Fprintln(env.Out, "RESULT: FAIL")
		return 1
	}
	if refused {
		fmt.Fprintln(env.Out, "RESULT: PASS (contract); refused by the profile")
		return 1
	}
	fmt.Fprintln(env.Out, "RESULT: PASS")
	return 0
}

// buildCommit says, for a binary built inside a git checkout, the commit it
// was built from, and ", modified" when the tree had uncommitted changes
// (Go stamps both into the binary). A binary with no stamp says nothing. The
// evaluation harness freezes it (hack/eval/skill-judge).
func buildCommit() string {
	rev, modified := vcsStamp()
	if rev == "" {
		return ""
	}
	if modified {
		return " (commit " + rev + ", modified)"
	}
	return " (commit " + rev + ")"
}

// buildInfo is debug.ReadBuildInfo; a test gives a binary a stamp.
var buildInfo = debug.ReadBuildInfo

// taggedVersion is a module version that names a release tag. A pseudo-version (a commit
// between tags) and a version with build metadata (a changed tree) are not one.
var taggedVersion = regexp.MustCompile(`^v(\d+\.\d+\.\d+(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?)$`)

var pseudoVersion = regexp.MustCompile(`\d{14}-[0-9a-f]{12}$`)

// releaseVersion is the version the binary reports. A release build has it from the build
// flag. `go install module@vX.Y.Z` cannot pass the flag, so there the version is the tag of
// the module that Go stamped into the binary; any other build stays the development version.
func releaseVersion() string {
	if version != devVersion {
		return version
	}
	info, ok := buildInfo()
	if !ok || pseudoVersion.MatchString(info.Main.Version) {
		return version
	}
	if m := taggedVersion.FindStringSubmatch(info.Main.Version); m != nil {
		return m[1]
	}
	return version
}

// vcsStamp is the commit Go stamped into the binary and whether the tree had
// uncommitted changes; "" when the binary has no stamp.
func vcsStamp() (rev string, modified bool) {
	info, ok := buildInfo()
	if !ok {
		return "", false
	}
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	return rev, modified
}
