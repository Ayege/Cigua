package main

import (
	"bytes"
	"context"
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"text/template"

	"github.com/ayege/cigua/adapters/inbound/cli"
	"github.com/ayege/cigua/core/domain"
)

// The Python Detector plugin scaffold. Guide 10 (docs/guides) walks through
// the same layout, so a change here goes with a change there.
//
//go:embed all:templates/plugin-python
var pluginTemplates embed.FS

const pluginTemplateRoot = "templates/plugin-python"

func init() { registry = append(registry, pluginNewCommands) }

func pluginNewCommands() []cli.Command {
	return []cli.Command{
		{Name: "plugin new", Summary: "scaffold a Python Detector plugin (SDK wiring, detector, tests, README)", Run: runPluginNew},
	}
}

var pluginNameRE = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)

type pluginScaffold struct {
	Name, Class, ID, Title, Listen, SDKSource string
}

func runPluginNew(_ context.Context, env *cli.Env, args []string) int {
	fset := cli.Flags(env, "plugin new")
	id := fset.String("detection", "", "catalog detection id the plugin reports, e.g. CG-DLP-002 (see cigua catalog)")
	dir := fset.String("dir", "", "directory to create (default: ./NAME)")
	sdk := fset.String("sdk", "", "path to a Cigua checkout's sdk/python (default: found from the current directory, else the GitHub repository)")
	listen := fset.String("listen", "127.0.0.1:50061", "address the generated plugin serves on")
	name, rest := splitName(args)
	if fset.Parse(rest) != nil || name == "" || *id == "" {
		fmt.Fprintln(env.Err, "usage: cigua plugin new NAME --detection ID [--dir DIR] [--sdk PATH]")
		return 2
	}
	if !pluginNameRE.MatchString(name) {
		fmt.Fprintf(env.Err, "plugin name %q: use lowercase letters, digits and dashes, e.g. acme-token-detector\n", name)
		return 2
	}
	entry, ok := env.Catalog.Lookup(domain.DetectionID(*id))
	if !ok {
		fmt.Fprintf(env.Err, "detection id %q is not in the catalog; run `cigua catalog` to list the ids\n", *id)
		return 2
	}
	target := *dir
	if target == "" {
		target = name
	}
	if entries, err := os.ReadDir(target); err == nil && len(entries) > 0 {
		fmt.Fprintf(env.Err, "%s already exists and is not empty\n", target)
		return 2
	}
	source, err := sdkSource(*sdk)
	if err != nil {
		fmt.Fprintln(env.Err, err)
		return 2
	}
	data := pluginScaffold{Name: name, Class: className(name), ID: string(entry.ID),
		Title: entry.Title, Listen: *listen, SDKSource: source}

	var written []string
	err = fs.WalkDir(pluginTemplates, pluginTemplateRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel := strings.TrimSuffix(strings.TrimPrefix(path, pluginTemplateRoot+"/"), ".tmpl")
		raw, err := pluginTemplates.ReadFile(path)
		if err != nil {
			return err
		}
		t, err := template.New(rel).Option("missingkey=error").Parse(string(raw))
		if err != nil {
			return err
		}
		var buf bytes.Buffer
		if err := t.Execute(&buf, data); err != nil {
			return err
		}
		out := filepath.Join(target, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(out), 0o750); err != nil {
			return err
		}
		written = append(written, rel)
		return os.WriteFile(out, buf.Bytes(), 0o644) // #nosec G306 -- plugin source code the user commits, not a secret
	})
	if err != nil {
		fmt.Fprintln(env.Err, "plugin new:", err)
		return 1
	}
	fmt.Fprintf(env.Out, "created %s: a Detector plugin for %s (%s)\n", target, entry.ID, entry.Title)
	for _, f := range written {
		fmt.Fprintf(env.Out, "  %s\n", f)
	}
	fmt.Fprintf(env.Out, "\nnext:\n  cd %s && uv sync --extra dev\n  edit detector.py: replace the placeholder rule with yours\n  uv run python detector.py\n  cigua plugin verify --endpoint %s    (fails on %s samples until the rule catches them)\n", target, *listen, entry.ID)
	return 0
}

// splitName takes the first non-flag argument as the plugin name, so both
// `plugin new NAME --detection ID` and `plugin new --detection ID NAME` work.
func splitName(args []string) (string, []string) {
	for i, a := range args {
		if !strings.HasPrefix(a, "-") && (i == 0 || !strings.HasPrefix(args[i-1], "-") || strings.Contains(args[i-1], "=")) {
			return a, append(append([]string{}, args[:i]...), args[i+1:]...)
		}
	}
	return "", args
}

// className turns acme-token-detector into AcmeTokenDetector.
func className(name string) string {
	var b strings.Builder
	for _, part := range strings.Split(name, "-") {
		if part != "" {
			b.WriteString(strings.ToUpper(part[:1]) + part[1:])
		}
	}
	return b.String()
}

// sdkSource is the [tool.uv.sources] entry for cigua-sdk: an explicit path,
// the sdk/python of the Cigua checkout the command runs in, or the GitHub
// repository.
func sdkSource(explicit string) (string, error) {
	path := explicit
	if path == "" {
		if wd, err := os.Getwd(); err == nil {
			for d := wd; ; d = filepath.Dir(d) {
				if _, err := os.Stat(filepath.Join(d, "sdk", "python", "pyproject.toml")); err == nil {
					path = filepath.Join(d, "sdk", "python")
					break
				}
				if filepath.Dir(d) == d {
					break
				}
			}
		}
	}
	if path == "" {
		return `cigua-sdk = { git = "https://github.com/Ayege/Cigua", subdirectory = "sdk/python" }`, nil
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(filepath.Join(abs, "pyproject.toml")); err != nil {
		return "", fmt.Errorf("--sdk %s: no pyproject.toml there (want a Cigua checkout's sdk/python)", path)
	}
	return fmt.Sprintf("cigua-sdk = { path = %q, editable = true }", abs), nil
}
