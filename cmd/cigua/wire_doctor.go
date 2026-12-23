package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/adapters/outbound/pluginrt"
	"github.com/ayege/cigua/core/ports"
	"github.com/ayege/cigua/internal/wiring"
)

func init() { registry = append(registry, doctorCommands) }

func doctorCommands() []cli.Command {
	return []cli.Command{{Name: "doctor", Summary: "check that scans can run here: the scanners, python3, the profile, the output paths; no network", Run: runDoctor}}
}

// The names of the doctor's checks that are not a scanner's.
const (
	checkVersion = "version"
	checkPlugins = "plugins"
	checkProfile = "profile"
	checkOutput  = "output"
	checkNetwork = "network"
)

// doctorTarget is the kind of target the doctor runs the scanners on: an
// empty folder.
const doctorTarget = "path"

// check is one line of the doctor's report.
type check struct {
	name   string
	ok     bool
	detail string
	fix    string // what to do, when not ok
}

// runDoctor checks what a scan and `cigua ci` need, and says what to do about
// each problem. It reads the machine and runs the scanners on an empty
// folder; it opens no network connection. Exit 0: nothing to fix; 1: at
// least one problem.
func runDoctor(ctx context.Context, env *cli.Env, args []string) int {
	fs := cli.Flags(env, "doctor")
	plugins := fs.String("plugins", "", "plugins `FILE` to check (default: .cigua/plugins.yaml or the built-in scanners)")
	profile := fs.String("profile", "", "SecurityProfile `FILE` to check (default: the built-in default profile)")
	if _, err := cli.Parse(fs, args); err != nil {
		return 2
	}
	checks := []check{versionCheck(env)}
	checks = append(checks, scannerChecks(ctx, *plugins)...)
	checks = append(checks, profileCheck(*profile), outputCheck(env), check{name: checkNetwork, ok: true,
		detail: "not needed: a scan reads files and calls no service"})

	problems := 0
	for _, c := range checks {
		mark := "ok  "
		if !c.ok {
			mark, problems = "FAIL", problems+1
		}
		fmt.Fprintf(env.Out, "%s  %-14s %s\n", mark, c.name, c.detail)
		if !c.ok && c.fix != "" {
			fmt.Fprintf(env.Out, "      fix: %s\n", c.fix)
		}
	}
	if problems > 0 {
		fmt.Fprintf(env.Out, "\n%d problem(s) found. Scans may fail until they are fixed.\n", problems)
		return 1
	}
	fmt.Fprintln(env.Out, "\nAll checks passed. Next: cigua scan .")
	return 0
}

func versionCheck(env *cli.Env) check {
	d := fmt.Sprintf("cigua %s (%s, %s/%s", env.Version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	if rev, _ := vcsStamp(); len(rev) >= 12 {
		d += ", commit " + rev[:12]
	}
	return check{name: checkVersion, ok: true, detail: d + ")"}
}

// scannerChecks runs each Scanner plugin of the plugins file (the built-in
// ones by default) on an empty folder. An interpreter that is missing is named
// before the run, with how to install it.
func scannerChecks(ctx context.Context, pluginsFile string) []check {
	cfg, source, err := pluginrt.ResolveConfig(pluginsFile)
	if err != nil {
		return []check{{name: checkPlugins, detail: err.Error(), fix: "correct the plugins file, or run without --plugins"}}
	}
	empty, err := os.MkdirTemp("", "cigua-doctor-")
	if err != nil {
		return []check{{name: checkPlugins, detail: "no temporary folder: " + err.Error(), fix: "make TMPDIR writable"}}
	}
	defer os.RemoveAll(empty) //nolint:errcheck // a folder this run made
	var out []check
	for _, spec := range cfg.OfKind("Scanner") {
		c := check{name: spec.Name, detail: describeScanner(spec, source)}
		if spec.Image != "" && len(spec.Command) == 0 {
			if _, err := exec.LookPath("docker"); err != nil {
				c.detail, c.fix = c.detail+": docker not found", "install docker, or use a scanner that is a command"
			} else {
				c.ok = true
			}
			out = append(out, c)
			continue
		}
		if in := pluginrt.Interpreter(spec.Command[0]); in != "" {
			if !pluginrt.InterpreterFound(in) {
				c.detail += ": " + filepath.Base(in) + " not found"
				c.fix = pluginrt.InstallHint(in) + " (then run cigua doctor again)"
				out = append(out, c)
				continue
			}
			c.detail += ", " + interpreterVersion(ctx, in)
		}
		ps, err := pluginrt.NewProcessScanners([]pluginrt.PluginSpec{spec})
		if err == nil {
			rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			_, err = ps.Scan(rctx, spec.Name, ports.ScanTarget{Kind: doctorTarget, Ref: empty})
			cancel()
		}
		if err != nil {
			c.detail += ": does not run: " + err.Error()
			c.fix = "reinstall cigua (see the README), or fix the plugin command in " + source
		} else {
			c.ok = true
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		out = append(out, check{name: checkPlugins, detail: "no scanner in " + source + ": every scan fails closed", fix: "remove the plugins file to use the built-in scanners"})
	}
	return out
}

// describeScanner says which program runs a scanner and where it came from.
func describeScanner(s pluginrt.PluginSpec, source string) string {
	switch {
	case s.Image != "" && len(s.Command) == 0:
		return "container image " + s.Image
	case len(s.Command) > 1 && s.Command[1] == "internal":
		return "built into cigua"
	case filepath.Base(s.Command[0]) == pluginrt.PickleScannerBin && filepath.Base(filepath.Dir(filepath.Dir(s.Command[0]))) == "pickle-scanner":
		return "built into cigua (written to the cache and checked by its SHA-256)"
	}
	if source == "built-in" {
		return s.Command[0]
	}
	return s.Command[0] + " (from " + source + ")"
}

// interpreterVersion is the first line of `<interpreter> --version`.
func interpreterVersion(ctx context.Context, interpreter string) string {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, interpreter, "--version").CombinedOutput() // #nosec G204 -- the interpreter named by a scanner's first line
	if err != nil {
		return filepath.Base(interpreter) + " (version unknown)"
	}
	line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	return line
}

// profileCheck loads the profile and the policy bundle that a scan decides with.
func profileCheck(path string) check {
	p, err := cli.LoadProfile(path)
	if err != nil {
		return check{name: checkProfile, detail: err.Error(), fix: "correct the file, or run `cigua init` for a starter profile"}
	}
	if _, err := wiring.LoadPolicy(nil, wiring.PolicyTrust{}); err != nil {
		return check{name: checkProfile, detail: "the built-in policy does not load: " + err.Error(), fix: "reinstall cigua"}
	}
	src := "built-in default"
	if path != "" {
		src = path
	}
	return check{name: checkProfile, ok: true, detail: fmt.Sprintf("%s loads (profile %s, fail on %s)", src, p.Name, p.FailOn)}
}

// outputCheck tries to create a file where `cigua ci` writes cigua.sarif (the
// working folder), and where the GitHub step summary goes, when it is set.
func outputCheck(env *cli.Env) check {
	wd, err := os.Getwd()
	if err != nil {
		return check{name: checkOutput, detail: err.Error(), fix: "run from an existing folder"}
	}
	f, err := os.CreateTemp(wd, ".cigua-doctor-*")
	if err != nil {
		return check{name: checkOutput, detail: "cannot write in " + wd + ": " + err.Error(),
			fix: "run from a folder you can write to, or pass --sarif PATH (or --sarif \"\") to cigua ci"}
	}
	name := f.Name()
	f.Close()       //nolint:errcheck // an empty file this run made
	os.Remove(name) //nolint:errcheck
	detail := "can write cigua.sarif in " + wd
	if sum := env.Getenv("GITHUB_STEP_SUMMARY"); sum != "" {
		g, err := os.OpenFile(sum, os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304 -- the runner's own summary file
		if err != nil {
			return check{name: checkOutput, detail: "cannot append to GITHUB_STEP_SUMMARY: " + err.Error(), fix: "check the runner's permissions"}
		}
		g.Close() //nolint:errcheck
		detail += " and the step summary"
	}
	return check{name: checkOutput, ok: true, detail: detail}
}
