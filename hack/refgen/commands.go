package main

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// The CLI and server references come from the binaries themselves: the
// command table `cigua help` prints and the flag list each command or
// server prints for -h (flag.PrintDefaults), so they cannot drift from the
// code that parses the flags.

// servers are the long-running binaries documented in servers.md.
var servers = []string{"cigua-guard", "cigua-operator", "cigua-worker", "cigua-broker"}

// helpEnv is the whole environment of every -h run. Defaults that come from
// the machine (the user name, the cache directory) print as placeholders,
// and no CIGUA_* variable of the generating shell leaks into the page. The
// runs happen in the directory that holds only the binaries, so no default
// depends on the checkout refgen runs in.
var helpEnv = []string{"USER=$USER", "CIGUA_INTEL_DIR=<user cache dir>/cigua/intel", "HOME=/nonexistent"}

type flagDoc struct {
	Name    string // without the leading dash
	Arg     string // argument name PrintDefaults shows ("string", "duration", or a `quoted` name)
	Usage   string
	Default string // as PrintDefaults prints it; empty for the zero value
}

type command struct {
	Name, Summary string
	Usage         []string // the "usage: ..." lines the command prints after its flags
	Flags         []flagDoc
}

// buildBinaries builds cigua and the servers into dir, in one go build.
func buildBinaries(root, dir string) error {
	args := []string{"build", "-o", dir + string(filepath.Separator)}
	for _, name := range append([]string{"cigua"}, servers...) {
		args = append(args, "./cmd/"+name)
	}
	cmd := exec.Command("go", args...) // #nosec G204 -- fixed command names
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("go %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return nil
}

// runHelp runs bin with args in its own directory under helpEnv and returns
// everything it printed. Exit codes are ignored: flag.ContinueOnError
// commands return 2 for -h, the servers' flag.ExitOnError exits 0.
func runHelp(bin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...) // #nosec G204 -- binaries this tool just built
	cmd.Dir, cmd.Env = filepath.Dir(bin), helpEnv
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return "", fmt.Errorf("%s %s: %v", filepath.Base(bin), strings.Join(args, " "), ctx.Err())
	}
	if _, exit := err.(*exec.ExitError); err != nil && !exit {
		return "", err
	}
	return string(out), nil
}

// parseCommands reads the command table of `cigua help`: groups, each a
// title line that ends in a colon and, under it, lines of two spaces, the
// name, at least two spaces and the summary, up to the next empty line. The
// commands come back by name. Other lines (the heading, the closing hint)
// are not commands; a command line that cannot be split is an error.
func parseCommands(help string) ([]command, error) {
	var cmds []command
	for _, section := range strings.Split(help, "\n\n") {
		lines := strings.Split(strings.TrimRight(section, "\n"), "\n")
		i := slices.IndexFunc(lines, func(l string) bool { return strings.HasSuffix(l, ":") && !strings.HasPrefix(l, " ") })
		if i < 0 {
			continue
		}
		lines = lines[i+1:]
		for _, line := range lines {
			name, summary, ok := strings.Cut(strings.TrimPrefix(line, "  "), "  ")
			if !ok || name == "" || !strings.HasPrefix(line, "  ") {
				return nil, fmt.Errorf("cigua help: cannot split %q into name and summary", line)
			}
			cmds = append(cmds, command{Name: name, Summary: strings.TrimSpace(summary)})
		}
	}
	if len(cmds) == 0 {
		return nil, fmt.Errorf("cigua help: no command table")
	}
	slices.SortFunc(cmds, func(a, b command) int { return strings.Compare(a.Name, b.Name) })
	return cmds, nil
}

var reDefault = regexp.MustCompile(`(?s)^(.*) \(default (.*)\)$`)

// parseFlags reads the flag list flag.PrintDefaults writes, and the
// "usage: ..." lines a command prints after it:
//
//	-name arg
//	    	usage (default value)
//	-v	usage of a one-letter flag without an argument
//
// It refuses any other line, so a change of format fails the generator
// instead of dropping flags.
func parseFlags(help string) (flags []flagDoc, synopsis []string, err error) {
	var usage [][]string
	for _, line := range strings.Split(strings.TrimRight(help, "\n"), "\n") {
		switch {
		case strings.HasPrefix(line, "Usage of "):
		case strings.HasPrefix(line, "usage: "):
			synopsis = append(synopsis, strings.TrimPrefix(line, "usage: "))
		case strings.HasPrefix(line, "  -"):
			head, rest, oneLine := strings.Cut(line[3:], "\t")
			name, arg, _ := strings.Cut(head, " ")
			flags = append(flags, flagDoc{Name: name, Arg: arg})
			usage = append(usage, nil)
			if oneLine {
				usage[len(usage)-1] = []string{rest}
			}
		case strings.HasPrefix(line, "    \t") && len(flags) > 0:
			usage[len(usage)-1] = append(usage[len(usage)-1], line[5:])
		default:
			return nil, nil, fmt.Errorf("unexpected line in flag help: %q", line)
		}
	}
	for i := range flags {
		u := strings.Join(usage[i], "\n")
		if m := reDefault.FindStringSubmatch(u); m != nil {
			u, flags[i].Default = m[1], m[2]
		}
		flags[i].Usage = u
	}
	return flags, synopsis, nil
}

// genericArgs are the argument names flag.PrintDefaults falls back to when
// a usage names none: "string" for a string flag, "value" for any other
// flag.Value. They say nothing about what to pass.
var genericArgs = []string{"string", "value"}

// checkArgs fails when a flag shows a generic argument name: its usage must
// name what to pass in backquotes, such as `FILE`, `DIR` or `URL`.
func checkArgs(flags []flagDoc) error {
	var bad []string
	for _, f := range flags {
		if slices.Contains(genericArgs, f.Arg) {
			bad = append(bad, "-"+f.Name+" "+f.Arg)
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("%s: name each argument in its usage in backquotes, such as `FILE`", strings.Join(bad, ", "))
	}
	return nil
}

// cliCommands runs `cigua help`, then `cigua <command> -h` for each command.
func cliCommands(bin string) ([]command, error) {
	help, err := runHelp(bin, "help")
	if err != nil {
		return nil, err
	}
	cmds, err := parseCommands(help)
	if err != nil {
		return nil, err
	}
	for i, c := range cmds {
		out, err := runHelp(bin, append(strings.Fields(c.Name), "-h")...)
		if err != nil {
			return nil, err
		}
		if !strings.HasPrefix(out, "Usage of ") {
			continue // no flag set: -h is not a flag (cigua version)
		}
		if cmds[i].Flags, cmds[i].Usage, err = parseFlags(out); err == nil {
			err = checkArgs(cmds[i].Flags)
		}
		if err != nil {
			return nil, fmt.Errorf("cigua %s -h: %w", c.Name, err)
		}
	}
	return cmds, nil
}

func flagTable(b *strings.Builder, flags []flagDoc) {
	rows := make([][]string, 0, len(flags))
	for _, f := range flags {
		rows = append(rows, []string{code(strings.TrimSpace("-" + f.Name + " " + f.Arg)), code(f.Default), cell(f.Usage)})
	}
	table(b, []string{"Flag", "Default", "Description"}, rows)
}

const placeholders = "`$USER` stands for the value of `USER`, and `<user cache dir>` for the " +
	"operating system's cache directory (`CIGUA_INTEL_DIR` overrides the intel directory)."

func cliPage(bin string) ([]byte, error) {
	cmds, err := cliCommands(bin)
	if err != nil {
		return nil, err
	}
	b := page("CLI reference", "the `cigua` binary (`cigua help` and `cigua <command> -h`, built from "+link("cmd/cigua")+")",
		"Every `cigua` command and its flags. A flag takes one dash or two (`-format` and `--format` "+
			"are the same). "+placeholders)
	rows := make([][]string, 0, len(cmds))
	for _, c := range cmds {
		rows = append(rows, []string{fmt.Sprintf("[`cigua %s`](#%s)", c.Name, slug("cigua "+c.Name)), cell(c.Summary)})
	}
	table(b, []string{"Command", "Summary"}, rows)
	for _, c := range cmds {
		fmt.Fprintf(b, "\n## cigua %s\n\n%s\n\n", c.Name, cell(c.Summary))
		for _, u := range c.Usage {
			fmt.Fprintf(b, "Usage: %s\n\n", code(u))
		}
		if len(c.Flags) == 0 {
			b.WriteString("No flags.\n")
			continue
		}
		flagTable(b, c.Flags)
	}
	return []byte(b.String()), nil
}

func serversPage(dir string) ([]byte, error) {
	b := page("Server flags", "the server binaries (`<server> -h`, built from "+link("cmd/")+")",
		"The flags of each long-running Cigua binary. The Helm chart sets them from its values "+
			"([Helm values](helm-values.md)); run a binary locally with the same flags. "+placeholders)
	for _, name := range servers {
		out, err := runHelp(filepath.Join(dir, name), "-h")
		if err != nil {
			return nil, err
		}
		flags, _, err := parseFlags(out)
		if err == nil {
			err = checkArgs(flags)
		}
		if err != nil {
			return nil, fmt.Errorf("%s -h: %w", name, err)
		}
		fmt.Fprintf(b, "## %s\n\nSource: %s.\n\n", name, link("cmd/"+name))
		flagTable(b, flags)
		b.WriteString("\n")
	}
	return []byte(strings.TrimSuffix(b.String(), "\n")), nil
}
