package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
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
	"github.com/ayege/cigua/adapters/outbound/store"
	"github.com/ayege/cigua/adapters/outbound/sys"
	"github.com/ayege/cigua/adapters/present/cyclonedx"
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
	paths, otlp, gateways         cli.StringList
	cluster                       bool
	custodian, trustDomain, trust string
	policyNamespaces              string // --cluster: where AgentPolicies count (B217)
	intelDir                      string
	intelNote                     string // set by discover when packages exist but the cache is empty
}

func registerInv(env *cli.Env, name string) (*invFlags, func([]string) ([]string, error)) {
	fs := cli.Flags(env, name)
	f := &invFlags{}
	fs.Var(&f.paths, "path", "source tree to inventory (repeatable)")
	fs.BoolVar(&f.cluster, "cluster", false, "inventory the current Kubernetes cluster (kubeconfig)")
	fs.Var(&f.otlp, "otlp", "OTLP JSON-lines span export (OBI / OTel Collector file exporter) (repeatable)")
	fs.Var(&f.gateways, "gateway-host", "host of the Cigua gateway; LLM calls through it are governed (repeatable)")
	fs.StringVar(&f.custodian, "custodian", "", "Cloud Custodian output directory (deploy/custodian policies)")
	fs.StringVar(&f.trustDomain, "trust-domain", "cluster.local", "SPIFFE trust domain for agent identities")
	fs.StringVar(&f.policyNamespaces, "policy-namespaces", v1alpha1.DefaultPolicyNamespace, "with --cluster: comma-separated namespaces whose AgentPolicies count, as the operator's -policy-namespaces (ADR-0047); an AgentPolicy elsewhere covers no agent")
	fs.StringVar(&f.trust, "trust-store", filepath.Join(".cigua", "trust.json"), "skill trust store")
	fs.StringVar(&f.intelDir, "intel-dir", defaultIntelDir(env), "threat-intel cache `DIR` from cigua intel sync (CG-POS-012/013)")
	return f, func(args []string) ([]string, error) { return cli.Parse(fs, args) }
}

func (f *invFlags) sources() ([]ports.InventorySource, error) {
	var src []ports.InventorySource
	for _, p := range f.paths {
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
	if len(src) == 0 {
		src = append(src, &inventory.Filesystem{Root: ".", TrustStore: &store.FileTrust{Path: f.trust}, Watch: catalog.AIPackages()})
	}
	return src, nil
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
	return inventoryAs(ctx, env, "inventory", args)
}

// inventoryAs runs the inventory under the name of the command used, so
// its help and errors name that command (B402).
func inventoryAs(ctx context.Context, env *cli.Env, name string, args []string) int {
	f, parse := registerInv(env, name)
	format := "table"
	if len(args) > 1 && args[0] == "--format" {
		format, args = args[1], args[2:]
	}
	if _, err := parse(args); err != nil {
		return 2
	}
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
		b, err := cyclonedx.Render(rep.Assets, "cigua-inventory", env.Version, time.Now())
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
	return 0
}

func keyProps(a domain.Asset) string {
	var out []string
	for _, k := range []string{"engine", "exposure", "auth", "signed", "trust", "privileged", "secrets_in_config", "agent_policy", "transport", "models", "via_gateway"} {
		if v := a.Properties[k]; v != "" && v != "false" {
			out = append(out, k+"="+v)
		}
	}
	sort.Strings(out)
	return truncate(fmt.Sprint(out), 80)
}

func runBOM(ctx context.Context, env *cli.Env, args []string) int {
	return inventoryAs(ctx, env, "bom", append([]string{"--format", "bom"}, args...))
}

func runPosture(ctx context.Context, env *cli.Env, args []string) int {
	f, parse := registerInv(env, "posture")
	var reportOut, format, failOn string
	rest := []string{}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--policyreport":
			if i+1 < len(args) {
				reportOut = args[i+1]
				i++
			}
		case "--format":
			if i+1 < len(args) {
				format = args[i+1]
				i++
			}
		case "--fail-on":
			if i+1 < len(args) {
				failOn = args[i+1]
				i++
			}
		default:
			rest = append(rest, args[i])
		}
	}
	if _, err := parse(rest); err != nil {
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
	fs, err := (&app.EvaluatePosture{Policy: pol, Catalog: env.Catalog, Clock: sys.Clock{}, IDs: sys.IDGen{}}).Evaluate(ctx, rep.Assets)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	if err := cli.WriteFindings(env, format, "", fs); err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	fmt.Fprintf(env.Out, "\n%d assets, %d posture findings\n", len(rep.Assets), len(fs))
	if f.intelNote != "" {
		fmt.Fprintln(env.Err, f.intelNote)
	}
	if reportOut != "" {
		var docs []byte
		for i, r := range policyreport.Render(fs, time.Now()) {
			b, _ := yaml.Marshal(r)
			if i > 0 {
				docs = append(docs, []byte("---\n")...)
			}
			docs = append(docs, b...)
		}
		if err := os.WriteFile(reportOut, docs, 0o644); err != nil { // #nosec G306 -- report is not secret
			fmt.Fprintln(env.Err, err)
			return 2
		}
		fmt.Fprintln(env.Out, "PolicyReports written to", reportOut)
	}
	if failOn != "" {
		min, err := domain.ParseSeverity(failOn)
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		if domain.MaxSeverity(fs) >= min {
			return 1
		}
	}
	return 0
}
