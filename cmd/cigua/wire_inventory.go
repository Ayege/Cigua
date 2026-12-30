package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/consoledata"
	"github.com/ayege/cigua/adapters/outbound/inventory"
	"github.com/ayege/cigua/adapters/outbound/opa"
	"github.com/ayege/cigua/adapters/outbound/registries"
	"github.com/ayege/cigua/adapters/outbound/store"
	"github.com/ayege/cigua/adapters/outbound/sys"
	"github.com/ayege/cigua/adapters/present/cyclonedx"
	"github.com/ayege/cigua/adapters/present/kubescape"
	"github.com/ayege/cigua/adapters/present/policyreport"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

func init() { registry = append(registry, inventoryCommands) }

func inventoryCommands() []cli.Command {
	return []cli.Command{
		{Name: "inventory", Summary: "discover AI assets (paths, cluster, traffic, cloud) as a table, JSON or AI-BOM", Run: runInventory},
		{Name: "posture", Summary: "evaluate AI posture rules over the inventory; PolicyReports", Run: runPosture},
		{Name: "bom", Summary: "write a CycloneDX 1.7 AI-BOM (same inputs as inventory)", Run: runBOM},
	}
}

type invFlags struct {
	paths, otlp, gateways, aiboms cli.StringList
	hfModels, hfTrusted           cli.StringList // Hugging Face provenance
	cluster                       bool
	custodian, trustDomain, trust string
	policyNamespaces              string // --cluster: where AgentPolicies count
	intelDir                      string
	intelNote                     string // set by discover when packages exist but the cache is empty
}

// registerInv registers the discovery flags the inventory commands share on
// a FlagSet named after the command used; each command adds its own.
func registerInv(env *cli.Env, name string) (*invFlags, *flag.FlagSet) {
	fs := cli.Flags(env, name)
	f := &invFlags{}
	fs.Var(&f.paths, "path", "source tree `DIR` to inventory (repeatable)")
	fs.BoolVar(&f.cluster, "cluster", false, "inventory the current Kubernetes cluster (kubeconfig)")
	fs.Var(&f.otlp, "otlp", "OTLP JSON-lines span export `FILE` (OBI / OTel Collector file exporter) (repeatable)")
	fs.Var(&f.gateways, "gateway-host", "`HOST` of the Cigua gateway; LLM calls through it are governed (repeatable)")
	fs.StringVar(&f.custodian, "custodian", "", "Cloud Custodian output `DIR` (deploy/custodian policies)")
	fs.Var(&f.hfModels, "hf-model", "Hugging Face model `hf://ORG/REPO[@REVISION][/PATH]` to list with its author, gating, last change and pickle files under PATH (repeatable; HF_ENDPOINT and HF_TOKEN apply)")
	fs.Var(&f.hfTrusted, "hf-trusted-author", "Hugging Face user or organization `NAME` whose models count as from a known author (repeatable; CG-POS-029)")
	fs.Var(&f.aiboms, "aibom", "CycloneDX AI-BOM written by Cisco AI BOM (cisco-aibom) or k8s-aibom (`PATH`, a file or a directory of them); merged with the other sources by asset (repeatable)")
	fs.StringVar(&f.trustDomain, "trust-domain", "cluster.local", "SPIFFE trust `DOMAIN` for agent identities")
	fs.StringVar(&f.policyNamespaces, "policy-namespaces", v1alpha1.DefaultPolicyNamespace, "with --cluster: comma-separated `NAMESPACES` whose AgentPolicies count, as the operator's -policy-namespaces (ADR-0047); an AgentPolicy elsewhere covers no agent")
	fs.StringVar(&f.trust, "trust-store", filepath.Join(".cigua", "trust.json"), "skill trust store `FILE`")
	fs.StringVar(&f.intelDir, "intel-dir", defaultIntelDir(env), "threat-intel cache `DIR` from cigua intel sync (CG-POS-012/013)")
	return f, fs
}

// parse reads the flags. A positional argument is a source tree, as in cigua
// scan: cigua inventory DIR is cigua inventory --path DIR.
func (f *invFlags) parse(fs *flag.FlagSet, args []string) error {
	trees, err := cli.Parse(fs, args)
	f.paths = append(f.paths, trees...)
	return err
}

func (f *invFlags) sources() ([]ports.InventorySource, error) {
	var src []ports.InventorySource
	for _, p := range f.paths {
		if _, err := os.Stat(p); err != nil { // a wrong name is no tree without AI assets
			return nil, err
		}
		src = append(src, &inventory.Filesystem{Root: p, TrustStore: &store.FileTrust{Path: f.trust}, Watch: catalog.AIPackages()})
	}
	if f.cluster {
		cfg, err := ctrl.GetConfig()
		if err != nil {
			return nil, err
		}
		s := runtime.NewScheme()
		_ = clientgoscheme.AddToScheme(s)
		_ = v1alpha1.AddToScheme(s)
		c, err := client.New(cfg, client.Options{Scheme: s})
		if err != nil {
			return nil, err
		}
		src = append(src, &inventory.Kubernetes{Client: c, TrustDomain: f.trustDomain,
			PolicyNamespaces: v1alpha1.PolicyNamespaces(v1alpha1.DefaultPolicyNamespace, f.policyNamespaces)})
	}
	if len(f.otlp) > 0 {
		src = append(src, &inventory.OTLP{Files: f.otlp, GatewayHosts: f.gateways})
	}
	if f.custodian != "" {
		src = append(src, &inventory.Custodian{OutputDir: f.custodian})
	}
	if len(f.hfModels) > 0 {
		cfg, err := registryConfig(os.Getenv)
		if err != nil {
			return nil, err
		}
		src = append(src, registries.NewHFProvenance(cfg, f.hfModels, f.hfTrusted))
	}
	if len(f.aiboms) > 0 {
		src = append(src, &inventory.AIBOM{Paths: f.aiboms})
	}
	if len(src) == 0 {
		src = append(src, &inventory.Filesystem{Root: ".", TrustStore: &store.FileTrust{Path: f.trust}, Watch: catalog.AIPackages()})
	}
	return src, nil
}

// unreadNote says which files name models that the inventory does not list, or
// is empty when there are none.
func (f *invFlags) unreadNote(rep app.DiscoveryReport) string {
	files := app.UnreadSummary(rep.Unread)
	if files == "" {
		return ""
	}
	aibom := (&inventory.AIBOM{}).Name()
	_, failed := rep.SourceErrors[aibom] // one bad file is an error, and the others are still read
	read := !failed || slices.ContainsFunc(rep.Assets, func(a domain.Asset) bool { return strings.Contains(a.Source, aibom) })
	if len(f.aiboms) > 0 && read {
		return "note: of the models and servers named only in these files, the list has those in the --aibom files it read; cigua does not list them itself: " + files
	}
	return "note: models and servers named only in these files are not listed: " + files +
		"; Cisco AI BOM reads code with a language model, and --aibom adds its output"
}

func discover(ctx context.Context, f *invFlags) (app.DiscoveryReport, error) {
	src, err := f.sources()
	if err != nil {
		return app.DiscoveryReport{}, err
	}
	rep, err := (&app.DiscoverAssets{Sources: src, Clock: sys.Clock{}}).Discover(ctx)
	if err != nil || f.intelDir == "" || len(app.PackagesOf(rep.Assets)) == 0 {
		return rep, err
	}
	advs, err := (&store.Advisories{Dir: f.intelDir}).List(ctx)
	if err != nil {
		return rep, fmt.Errorf("intel cache: %w", err)
	}
	if len(advs) == 0 {
		f.intelNote = "note: no threat-intel cache; run `cigua intel sync` to check AI packages and MCP servers for known vulnerabilities"
	}
	rep.Assets = app.MatchAdvisories(rep.Assets, advs)
	return rep, nil
}

// localDiscoverer is the console's local inventory: discovery over paths,
// advisory matching, and the posture rules, as cigua posture runs them.
func localDiscoverer(env *cli.Env, pol ports.PolicyDecider, paths []string, trust, intelDir string) consoledata.Discoverer {
	return func(ctx context.Context) ([]domain.Asset, []domain.Finding, error) {
		f := &invFlags{paths: paths, trust: trust, intelDir: intelDir, trustDomain: "cluster.local"}
		rep, err := discover(ctx, f)
		if err != nil {
			return nil, nil, err
		}
		fs, err := (&app.EvaluatePosture{Policy: pol, Catalog: env.Catalog, Clock: sys.Clock{}, IDs: sys.IDGen{}}).Evaluate(ctx, rep.Assets)
		return rep.Assets, fs, err
	}
}

func runInventory(ctx context.Context, env *cli.Env, args []string) int {
	f, fs := registerInv(env, "inventory")
	formats := []string{"table", "json", "bom"}
	format := fs.String("format", "table", "output `FORMAT`: "+strings.Join(formats, "|")+" (CycloneDX 1.7 AI-BOM, as cigua bom)")
	if err := f.parse(fs, args); err != nil {
		return 2
	}
	if err := cli.CheckFormat(*format, formats); err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	return writeInventory(ctx, env, f, *format)
}

func runBOM(ctx context.Context, env *cli.Env, args []string) int {
	f, fs := registerInv(env, "bom")
	if err := f.parse(fs, args); err != nil {
		return 2
	}
	return writeInventory(ctx, env, f, "bom")
}

// writeInventory discovers the assets and writes them in format.
func writeInventory(ctx context.Context, env *cli.Env, f *invFlags, format string) int {
	rep, err := discover(ctx, f)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	for s, e := range rep.SourceErrors {
		fmt.Fprintf(env.Err, "warning: source %s: %s\n", s, e)
	}
	switch format {
	case "json":
		b, _ := json.MarshalIndent(rep.Assets, "", "  ")
		fmt.Fprintln(env.Out, string(b))
	case "bom":
		b, err := cyclonedx.Render(rep.Assets, rep.NotRead(), "cigua-inventory", env.Version, time.Now())
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		fmt.Fprintln(env.Out, string(b))
	default:
		tw := tabwriter.NewWriter(env.Out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "KIND\tNAME\tLOCATION\tSOURCE\tKEY PROPERTIES")
		for _, a := range rep.Assets {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", a.Kind, truncate(a.Name, 40), truncate(a.Location, 60), a.Source, keyProps(a))
		}
		_ = tw.Flush()
		fmt.Fprintf(env.Out, "%d assets\n", len(rep.Assets))
	}
	// On stderr, so json and bom output stays pure.
	if note := f.unreadNote(rep); note != "" {
		fmt.Fprintln(env.Err, note)
	}
	return 0
}

func keyProps(a domain.Asset) string {
	var out []string
	for _, k := range []string{"engine", "exposure", "auth", "signed", "trust", "privileged", "secrets_in_config", "agent_policy", "transport", "models", "via_gateway", "author", "gated", "pickle_files"} {
		if v := a.Properties[k]; v != "" && v != "false" {
			out = append(out, k+"="+v)
		}
	}
	sort.Strings(out)
	return truncate(fmt.Sprint(out), 80)
}

func runPosture(ctx context.Context, env *cli.Env, args []string) int {
	f, fs := registerInv(env, "posture")
	format := fs.String("format", "table", "output `FORMAT`: "+strings.Join(cli.FindingFormats, "|"))
	var g gate
	g.register(fs, "a posture finding")
	reportOut := fs.String("policyreport", "", "also write the findings as Kubernetes PolicyReports (YAML) to `FILE`")
	var kubescapeReports cli.StringList
	fs.Var(&kubescapeReports, "kubescape", "Kubescape JSON report `FILE` (kubescape scan --format json); its failed controls on inventoried assets join the findings (ADR-0073) (repeatable)")
	if err := f.parse(fs, args); err != nil {
		return 2
	}
	// Refused before discovery, which may scan a cluster or a cloud.
	if err := cli.CheckFormat(*format, cli.FindingFormats); err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	if err := g.parse(); err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	// Read before discovery too: a report that cannot be read stops the run.
	hardening, err := importReports(ctx, env, kubescape.Importer{}, kubescapeReports, false)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	rep, err := discover(ctx, f)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	pol, err := opa.New()
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	findings, err := (&app.EvaluatePosture{Policy: pol, Catalog: env.Catalog, Clock: sys.Clock{}, IDs: sys.IDGen{}}).Evaluate(ctx, rep.Assets)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	onAssets, offInventory := app.FindingsOnAssets(hardening, rep.Assets)
	findings = append(findings, onAssets...)
	sort.SliceStable(findings, func(i, j int) bool { return findings[i].Severity > findings[j].Severity })
	if err := cli.WriteFindings(env, *format, "", findings); err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	// On stderr, so json, ocsf and sarif output stays pure.
	fmt.Fprintf(env.Err, "\n%d assets, %d posture findings\n", len(rep.Assets), len(findings))
	if offInventory > 0 {
		fmt.Fprintf(env.Err, "%d Kubescape findings are on objects the inventory does not hold and were left out (cigua import kubescape lists them)\n", offInventory)
	}
	if f.intelNote != "" {
		fmt.Fprintln(env.Err, f.intelNote)
	}
	if note := f.unreadNote(rep); note != "" {
		fmt.Fprintln(env.Err, note)
	}
	if *reportOut != "" {
		var docs []byte
		for i, r := range policyreport.Render(findings, time.Now()) {
			b, _ := yaml.Marshal(r)
			if i > 0 {
				docs = append(docs, []byte("---\n")...)
			}
			docs = append(docs, b...)
		}
		if err := os.WriteFile(*reportOut, docs, 0o644); err != nil { // #nosec G306 -- report is not secret
			fmt.Fprintln(env.Err, err)
			return 2
		}
		fmt.Fprintln(env.Out, "PolicyReports written to", *reportOut)
	}
	if g.fails(findings) {
		return 1
	}
	return 0
}
