package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/scanapi"
	"github.com/ayege/cigua/adapters/outbound/sys"
	"github.com/ayege/cigua/adapters/present/activity"
	"github.com/ayege/cigua/adapters/present/incident"
	"github.com/ayege/cigua/adapters/present/ocsf"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
)

func init() { registry = append(registry, correlateCommands) }

func correlateCommands() []cli.Command {
	return []cli.Command{{Name: "correlate",
		Summary: "group exported findings, decisions and approvals into incidents and tie them to the inventory (ADR-0081): cigua correlate --findings f.ocsf --decisions d.json --approvals a.json --inventory inv.json",
		Run:     runCorrelate}}
}

var correlateFormats = []string{"table", formatJSON, "ocsf"}

// maxCorrelateInput bounds one input file: it is read whole.
const maxCorrelateInput = 256 << 20

func runCorrelate(_ context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "correlate")
	var findings, decisions, approvals, inventory multiFlag
	fs.Var(&findings, "findings", "findings as OCSF JSON lines `FILE` (cigua findings, scan or posture --format ocsf); repeatable")
	fs.Var(&decisions, "decisions", "decisions as JSON lines `FILE` (cigua decisions --format json); repeatable")
	fs.Var(&approvals, "approvals", "approvals `FILE` (the output of cigua approvals list, or of GET /v1/approvals); repeatable. Only ids, status, times and the hold detail are read, never the arguments")
	fs.Var(&inventory, "inventory", "inventory `FILE` (cigua inventory --format json); repeatable")
	format := fs.String("format", "table", "output `FORMAT`: "+strings.Join(correlateFormats, "|")+" (ocsf: one Incident Finding, class 2005, per line)")
	output := fs.String("o", "", "write to `FILE` instead of stdout")
	around := fs.String("graph", "", "print the graph around one `ENTITY` as a list, not the incidents: asset:ID, finding:ID, agent:SPIFFE-ID, session:AGENT/SESSION, call:ID, inspection:ID, approval:ID or incident:ID")
	depth := fs.Int("depth", 2, "with --graph: how many relations away from the entity (1 to 6)")
	pos, err := cli.Parse(fs, args)
	if err != nil || len(pos) > 0 {
		fmt.Fprintln(env.Err, "usage: cigua correlate [--findings FILE] [--decisions FILE] [--approvals FILE] [--inventory FILE] [--format table|json|ocsf] [--graph ENTITY]")
		return 2
	}
	if err := cli.CheckFormat(*format, correlateFormats); err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	if *depth < 1 || *depth > 6 {
		fmt.Fprintln(env.Err, "--depth must be 1 to 6")
		return 2
	}
	in, err := correlateInput(findings, decisions, approvals, inventory)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	in.Catalog, in.Now = env.Catalog, sys.Clock{}.Now()
	c := app.Correlate(in)

	out := env.Out
	if *output != "" {
		f, err := os.OpenFile(*output, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		defer f.Close()
		out = f
	}
	if *around != "" {
		id, err := domain.ParseEntityID(*around)
		if err != nil {
			fmt.Fprintln(env.Err, err)
			return 2
		}
		v, ok := c.Graph.Around(id, *depth, 200)
		if !ok {
			fmt.Fprintf(env.Err, "no entity %s in these records\n", id)
			return 1
		}
		incident.GraphList(out, c.Graph, v)
		return 0
	}
	if err := writeIncidents(out, *format, c, in.Findings, env); err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	nodes, edges := c.Graph.Size()
	fmt.Fprintf(env.Err, "%d incidents from %d findings, %d decisions, %d approvals and %d assets (%d entities, %d relations)\n",
		len(c.Incidents), len(in.Findings), len(in.Decisions), len(in.Approvals), len(in.Assets), nodes, edges)
	return 0
}

func writeIncidents(w io.Writer, format string, c app.Correlation, findings []domain.Finding, env *cli.Env) error {
	var b []byte
	var err error
	switch format {
	case formatJSON:
		if b, err = incident.JSON(c); err == nil {
			b = append(b, '\n')
		}
	case "ocsf":
		b, err = ocsf.MarshalIncidents(c, findings, env.Catalog, cliProduct(env))
	default:
		incident.Table(w, c)
		return nil
	}
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// multiFlag is a flag given several times.
type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func readInput(name string) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", name)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxCorrelateInput+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if len(b) > maxCorrelateInput {
		return nil, fmt.Errorf("%s: larger than %d MiB", name, maxCorrelateInput>>20)
	}
	return b, nil
}

// correlateInput reads the exported files as untrusted input: whole and
// well-formed, or the command stops and names the file.
func correlateInput(findings, decisions, approvals, inventory []string) (app.GraphInput, error) {
	var in app.GraphInput
	if len(findings)+len(decisions)+len(approvals)+len(inventory) == 0 {
		return in, errors.New("nothing to correlate: give --findings, --decisions, --approvals or --inventory")
	}
	each := func(files []string, read func([]byte) error) error {
		for _, name := range files {
			b, err := readInput(name)
			if err == nil {
				err = read(b)
			}
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
		return nil
	}
	err := each(findings, func(b []byte) error {
		return activity.Lines(b, func(line []byte) error {
			f, err := ocsf.Decode(line)
			in.Findings = append(in.Findings, f)
			return err
		})
	})
	if err == nil {
		err = each(decisions, func(b []byte) error {
			ds, err := activity.DecodeDecisions(b)
			in.Decisions = append(in.Decisions, ds...)
			return err
		})
	}
	if err == nil {
		err = each(approvals, func(b []byte) error {
			as, err := scanapi.DecodeApprovals(b)
			in.Approvals = append(in.Approvals, as...)
			return err
		})
	}
	if err == nil {
		err = each(inventory, func(b []byte) error {
			var as []domain.Asset
			if err := json.Unmarshal(b, &as); err != nil {
				return fmt.Errorf("inventory: %w", err)
			}
			in.Assets = append(in.Assets, as...)
			return nil
		})
	}
	return in, err
}
