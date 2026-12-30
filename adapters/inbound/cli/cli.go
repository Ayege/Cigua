// Package cli is the command framework and shared helpers for the cigua CLI
// (an inbound adapter). Commands are registered by cmd/cigua, which wires
// outbound adapters into use cases.
package cli

import (
	"cmp"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/ayege/cigua/adapters/present/ocsf"
	"github.com/ayege/cigua/adapters/present/sarif"
	"github.com/ayege/cigua/adapters/present/table"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/domain"
)

// Env is what every command receives.
type Env struct {
	Out, Err io.Writer
	Version  string
	Catalog  *domain.Catalog
	Getenv   func(string) string
}

// Command is one CLI command ("scan", "policy test", ...).
type Command struct {
	Name    string // space-separated path, e.g. "policy test"
	Summary string
	// Hidden keeps the command out of the help: an internal entry point
	// that cigua starts as a child process of itself.
	Hidden bool
	Run    func(ctx context.Context, env *Env, args []string) int
}

// Group is a titled list of commands in the help.
type Group struct {
	Title string
	Names []string
}

// App dispatches commands.
type App struct {
	cmds   map[string]Command
	groups []Group
}

// Group sets how the help lists the commands: the groups in order, each
// with its commands in the order given. A command no group names is listed
// last, under "Other commands", so none is ever left out of the help.
func (a *App) Group(groups ...Group) *App {
	a.groups = groups
	return a
}

// Unlisted are the visible commands that no group names, sorted. A test keeps
// it empty.
func (a *App) Unlisted() []string {
	named := map[string]bool{}
	for _, g := range a.groups {
		for _, n := range g.Names {
			named[n] = true
		}
	}
	var out []string
	for n, c := range a.cmds {
		if !c.Hidden && !named[n] {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// Names are the visible commands, sorted.
func (a *App) Names() []string {
	var out []string
	for n, c := range a.cmds {
		if !c.Hidden {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// New creates an app with commands.
func New(cmds ...Command) *App {
	a := &App{cmds: map[string]Command{}}
	for _, c := range cmds {
		a.cmds[c.Name] = c
	}
	return a
}

// Run dispatches args to the longest matching command name.
func (a *App) Run(ctx context.Context, env *Env, args []string) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		a.usage(env.Out)
		return 0
	}
	for n := min(3, len(args)); n >= 1; n-- {
		name := strings.Join(args[:n], " ")
		if c, ok := a.cmds[name]; ok {
			return c.Run(ctx, env, args[n:])
		}
	}
	fmt.Fprintf(env.Err, "cigua: unknown command %q; run `cigua help`\n", strings.Join(args, " "))
	return 2
}

// usage prints the help: the groups in order (or, with none set, one
// alphabetical list under "Commands:"), every command with its summary.
func (a *App) usage(w io.Writer) {
	fmt.Fprintln(w, "cigua: open-source AI security platform")
	groups := a.groups
	if len(groups) == 0 {
		groups = []Group{{Title: "Commands", Names: a.Names()}}
	} else if rest := a.Unlisted(); len(rest) > 0 {
		groups = append(slices.Clone(groups), Group{Title: "Other commands", Names: rest})
	}
	width := 0
	for n, c := range a.cmds {
		if !c.Hidden {
			width = max(width, len(n))
		}
	}
	// At least two spaces between name and summary, so the table splits
	// unambiguously (hack/refgen reads it for docs/reference/cli.md).
	for _, g := range groups {
		fmt.Fprintf(w, "\n%s:\n", g.Title)
		for _, n := range g.Names {
			if c, ok := a.cmds[n]; ok && !c.Hidden {
				fmt.Fprintf(w, "  %-*s  %s\n", width, n, c.Summary)
			}
		}
	}
	fmt.Fprintln(w, "\nRun `cigua <command> -h` for flags.")
}

// Flags creates a flag set that writes errors to env.Err.
func Flags(env *Env, name string) *flag.FlagSet {
	fs := flag.NewFlagSet("cigua "+name, flag.ContinueOnError)
	fs.SetOutput(env.Err)
	return fs
}

// Warn prints each warning (a deprecated field a loaded file sets) to
// env.Err. Warnings never change the exit code.
func Warn(env *Env, warnings ...string) {
	for _, w := range warnings {
		fmt.Fprintln(env.Err, "warning:", w)
	}
}

// LoadProfile loads a SecurityProfile file, or the default profile if path is empty.
func LoadProfile(path string) (domain.Profile, error) {
	if path == "" {
		return domain.DefaultProfile(), nil
	}
	p, err := v1alpha1.LoadProfile(path)
	if err != nil {
		return domain.Profile{}, err
	}
	return p.ToDomain()
}

// ParseProfile is LoadProfile for the bytes of a profile file called name.
func ParseProfile(name string, data []byte) (domain.Profile, error) {
	p, err := v1alpha1.ParseProfile(name, data)
	if err != nil {
		return domain.Profile{}, err
	}
	return p.ToDomain()
}

// FindingFormats are the formats WriteFindings writes ("" is table).
var FindingFormats = []string{"table", "json", "ocsf", "sarif"}

// CheckFormat refuses a format that is not one of formats, naming them, so
// a command can refuse it before doing any work.
func CheckFormat(format string, formats []string) error {
	if slices.Contains(formats, format) {
		return nil
	}
	return fmt.Errorf("unknown format %q (%s)", format, strings.Join(formats, "|"))
}

// WriteFindings renders findings in one of FindingFormats.
func WriteFindings(env *Env, format, outPath string, fs []domain.Finding) error {
	return WriteFindingsWith(env, format, outPath, fs, nil)
}

// WriteFindingsWith is WriteFindings with what a scan knows about its findings
// (their fingerprints, and what let them through), which SARIF carries.
func WriteFindingsWith(env *Env, format, outPath string, fs []domain.Finding, notes map[string]sarif.Annotation) error {
	if err := CheckFormat(cmp.Or(format, "table"), FindingFormats); err != nil {
		return err // before an output file is created
	}
	w := env.Out
	if outPath != "" && outPath != "-" {
		f, err := os.Create(outPath)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	switch format {
	case "ocsf", "json":
		b, err := ocsf.MarshalLines(fs, env.Catalog, ocsf.Product{Name: "Cigua", Vendor: "Cigua", Version: env.Version})
		if err != nil {
			return err
		}
		_, err = w.Write(b)
		return err
	case "sarif":
		b, err := sarif.RenderWith(fs, env.Catalog, env.Version, notes)
		if err != nil {
			return err
		}
		_, err = w.Write(append(b, '\n'))
		return err
	}
	return table.Findings(w, fs)
}

// StringList is a repeatable string flag.
type StringList []string

func (s *StringList) String() string     { return strings.Join(*s, ",") }
func (s *StringList) Set(v string) error { *s = append(*s, v); return nil }

// ParseFlags is Parse for a command that takes no positional arguments. One that
// is given is an error, so that it is not taken for what the command read.
func ParseFlags(fs *flag.FlagSet, args []string) error {
	pos, err := Parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		err = fmt.Errorf("%s: unexpected argument %q: this command takes flags only (-h lists them)", fs.Name(), pos[0])
		fmt.Fprintln(fs.Output(), err)
	}
	return err
}

// Parse parses flags that may appear before or after positional arguments
// (`cigua ci PATH --sarif out.sarif`) and returns the positional arguments.
func Parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		if rest[0] == "--" {
			return append(pos, rest[1:]...), nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}
