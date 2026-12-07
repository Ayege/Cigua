package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/opa"
	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/conformance/verify"
	pluginv1 "github.com/ayege/cigua/contracts/gen/go/cigua/plugin/v1"
)

func init() { registry = append(registry, coreCommands) }

func coreCommands() []cli.Command {
	return []cli.Command{
		{Name: "version", Summary: "print the version", Run: func(_ context.Context, env *cli.Env, _ []string) int {
			fmt.Fprintf(env.Out, "cigua %s\n", env.Version)
			return 0
		}},
		{Name: "catalog", Summary: "list detection ids (OWASP / ATLAS / OCSF mappings)", Run: runCatalog},
		{Name: "policy test", Summary: "run Rego unit tests (bundle + --policy-dir)", Run: runPolicyTest},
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
				"owasp_llm": e.OWASPLLM, "owasp_llm_2026": e.OWASPLLM2026, "owasp_agentic": e.OWASPAgentic, "atlas": e.ATLAS})
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Fprintln(env.Out, string(b))
		return 0
	}
	for _, e := range entries {
		std := strings.Join(slices.Concat(e.OWASPLLM, e.OWASPLLM2026, e.OWASPAgentic, e.ATLAS), " ")
		fmt.Fprintf(env.Out, "%-11s %-9s %-16s %s  [%s]\n", e.ID, e.DefaultSeverity, e.Category, e.Title, std)
	}
	return 0
}

func runPolicyTest(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "policy test")
	var dirs cli.StringList
	fs.Var(&dirs, "policy-dir", "extra directory of .rego files and tests (repeatable)")
	if fs.Parse(args) != nil {
		return 2
	}
	results, err := opa.Test(ctx, dirs...)
	if err != nil {
		fmt.Fprintln(env.Err, "policy test:", err)
		return 2
	}
	failed := 0
	for _, r := range results {
		status := "PASS"
		if !r.Pass {
			status, failed = "FAIL", failed+1
		}
		fmt.Fprintf(env.Out, "%s %s.%s %s\n", status, r.Package, r.Name, r.Error)
	}
	fmt.Fprintf(env.Out, "%d tests, %d failed\n", len(results), failed)
	if failed > 0 {
		return 1
	}
	return 0
}

func runPluginVerify(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "plugin verify")
	endpoint := fs.String("endpoint", "", "plugin gRPC endpoint host:port (required)")
	kind := fs.String("kind", "detector", "plugin kind: detector | extractor")
	transport := pluginrt.TransportFlags(fs, "")
	budget := fs.Duration("budget", 0, "p95 latency budget (default 50ms for detectors, 2s for extractors)")
	fixture := fs.String("fixture", "", "extractor only: sample file whose extracted text must contain --expect")
	fixtureType := fs.String("fixture-type", "", "extractor only: media type of --fixture")
	expect := fs.String("expect", "", "extractor only: text expected in the extraction of --fixture")
	if fs.Parse(args) != nil || *endpoint == "" || (*kind != "detector" && *kind != "extractor") {
		fmt.Fprintln(env.Err, "usage: cigua plugin verify --endpoint host:port [--kind detector|extractor]")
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
	if !rep.Passed() {
		fmt.Fprintln(env.Out, "RESULT: FAIL")
		return 1
	}
	fmt.Fprintln(env.Out, "RESULT: PASS")
	return 0
}
