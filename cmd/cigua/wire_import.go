package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/sys"
	"github.com/ayege/cigua/adapters/present/kubescape"
	"github.com/ayege/cigua/adapters/present/sarif"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

func init() { registry = append(registry, importCommands) }

// importCommands has one command per FindingImporter (Phase 13, B282).
func importCommands() []cli.Command {
	return []cli.Command{
		{Name: "import sarif", Summary: "read another tool's SARIF 2.1.0 log into Cigua findings (CG-EXT-001; --trust-ids keeps a Cigua id the log names)",
			Run: runImport(sarif.Importer{}, true)},
		{Name: "import kubescape", Summary: "read a Kubescape JSON report (kubescape scan --format json) into Cigua findings, one per failed control (ADR-0073)",
			Run: runImport(kubescape.Importer{}, false)},
	}
}

// runImport runs one importer; ids says whether it has --trust-ids: a Kubescape
// control id is never a Cigua id, so only the SARIF reader offers it (B617).
func runImport(imp ports.FindingImporter, ids bool) func(context.Context, *cli.Env, []string) int {
	return func(ctx context.Context, env *cli.Env, args []string) int {
		fs := cli.Flags(env, "import "+imp.Format())
		format := fs.String("format", "table", "output `FORMAT`: "+strings.Join(cli.FindingFormats, "|"))
		output := fs.String("o", "", "write findings to `FILE` instead of stdout")
		var trust *bool
		if ids {
			trust = fs.Bool("trust-ids", false, "keep a Cigua detection id the file names (a CG-... rule id or tag) instead of CG-EXT-001: only for a file you trust, as the log is unsigned and any tool can name an id (B617)")
		}
		var g gate
		g.register(fs, "an imported finding")
		files, err := cli.Parse(fs, args)
		if err != nil {
			return 2
		}
		if len(files) == 0 {
			fmt.Fprintf(env.Err, "usage: cigua import %s [flags] FILE...\n", imp.Format())
			return 2
		}
		if err := cli.CheckFormat(*format, cli.FindingFormats); err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		if err := g.parse(); err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		findings, err := importReports(ctx, env, imp, files, trust != nil && *trust)
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		if err := cli.WriteFindings(env, *format, *output, findings); err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		fmt.Fprintf(env.Err, "\n%d findings imported from %d file(s)\n", len(findings), len(files))
		if g.fails(findings) {
			return 1
		}
		return 0
	}
}

// importReports reads every file with imp, through app.ImportFindings.
func importReports(ctx context.Context, env *cli.Env, imp ports.FindingImporter, files []string, trustIDs bool) ([]domain.Finding, error) {
	uc := &app.ImportFindings{Importer: imp, Catalog: env.Catalog, Clock: sys.Clock{}, IDs: sys.IDGen{}, TrustIDs: trustIDs}
	var findings []domain.Finding
	for _, name := range files {
		got, err := importFile(ctx, uc, name)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		findings = append(findings, got...)
	}
	return findings, nil
}

func importFile(ctx context.Context, uc *app.ImportFindings, name string) ([]domain.Finding, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return uc.Import(ctx, f)
}

// gate is a --fail-on flag: the severity at or above which a command's
// findings make it exit 1.
type gate struct {
	value string
	at    domain.Severity
}

// register adds --fail-on to fs; what names the findings it counts.
func (g *gate) register(fs *flag.FlagSet, what string) {
	fs.StringVar(&g.value, "fail-on", "", "exit 1 when "+what+" is at or above this `SEVERITY`: info|low|medium|high|critical")
}

// parse reads the flag's value, so a command can refuse it before any work.
func (g *gate) parse() (err error) {
	if g.value != "" {
		g.at, err = domain.ParseSeverity(g.value)
	}
	return err
}

// fails reports whether fs fail the gate.
func (g *gate) fails(fs []domain.Finding) bool {
	return g.value != "" && domain.MaxSeverity(fs) >= g.at
}
