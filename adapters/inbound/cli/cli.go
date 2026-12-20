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
	Run     func(ctx context.Context, env *Env, args []string) int
}

// App dispatches commands.
type App struct {
	cmds map[string]Command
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

func (a *App) usage(w io.Writer) {
	fmt.Fprintln(w, "cigua: open-source AI security platform\n\nCommands:")
	names := make([]string, 0, len(a.cmds))
	width := 0
	for n := range a.cmds {
		names = append(names, n)
		width = max(width, len(n))
	}
	sort.Strings(names)
	// At least two spaces between name and summary, so the table splits
	// unambiguously (hack/refgen reads it for docs/reference/cli.md).
	for _, n := range names {
		fmt.Fprintf(w, "  %-*s  %s\n", width, n, a.cmds[n].Summary)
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
