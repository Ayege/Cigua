package pluginrt

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Interpreter is the program a script plugin starts with, read from its
// "#!" line: "python3" for "#!/usr/bin/env python3", the path for
// "#!/usr/bin/python3". It is "" for a binary, a file that cannot be read and
// a script without the line. path is a file or a name on PATH.
func Interpreter(path string) string {
	if !strings.ContainsRune(path, filepath.Separator) {
		p, err := exec.LookPath(path)
		if err != nil {
			return ""
		}
		path = p
	}
	f, err := os.Open(path) // #nosec G304 -- a plugin command from the operator's config
	if err != nil {
		return ""
	}
	defer f.Close()           //nolint:errcheck // read-only
	head := make([]byte, 256) // a binary has no line to read: look at its start only
	n, _ := io.ReadFull(f, head)
	line, _, _ := strings.Cut(string(head[:n]), "\n")
	if !strings.HasPrefix(line, "#!") {
		return ""
	}
	fields := strings.Fields(line[2:])
	if len(fields) == 0 {
		return ""
	}
	if filepath.Base(fields[0]) != "env" {
		return fields[0]
	}
	for _, a := range fields[1:] {
		if !strings.HasPrefix(a, "-") && !strings.Contains(a, "=") {
			return a
		}
	}
	return ""
}

// InterpreterFound says whether the interpreter that Interpreter names can
// be started: a name is looked up on PATH, a path must exist.
func InterpreterFound(interpreter string) bool {
	if strings.ContainsRune(interpreter, filepath.Separator) {
		_, err := os.Stat(interpreter)
		return err == nil
	}
	_, err := exec.LookPath(interpreter)
	return err == nil
}

// InstallHint says how to get an interpreter the reference scanners need.
func InstallHint(interpreter string) string {
	if strings.HasPrefix(filepath.Base(interpreter), "python") {
		return "install Python 3.10 or later (Debian 12 or Ubuntu 22.04 and later: apt install python3; macOS: brew install python; Alpine: apk add python3; Windows: winget install Python.Python.3.13), or run the container image, which has it"
	}
	return "install " + filepath.Base(interpreter)
}

// pickleMinPython is the oldest Python 3 (its minor version) the pickle
// scanner runs on: its syntax is 3.10's, and so is sys.stdlib_module_names,
// which its ratings read (on 3.9 they change without an error).
const pickleMinPython = 10

// pythonVersion reads "Python 3.9.6" as 3, 9; ok is false for anything else.
var pythonVersion = regexp.MustCompile(`^Python (\d+)\.(\d+)`)

// InterpreterError is why the interpreter of a script plugin cannot run it:
// it is not on the machine, or it is older than the plugin needs.
type InterpreterError struct {
	Problem string // "python3 not found", "python3 is Python 3.9.6"
	Fix     string
	needs   string // who needs what
}

func (e *InterpreterError) Error() string {
	return fmt.Sprintf("%s: %s, so nothing it reads was checked. Fix: %s", e.Problem, e.needs, e.Fix)
}

// CheckInterpreter checks the interpreter of a script plugin: that it is on
// the machine and, for the pickle scanner, that it is Python 3.10 or later.
// version is the first line of `<interpreter> --version`, "" for a binary,
// for a plugin that brings its own PATH or when nothing could be read. err is
// an *InterpreterError.
func CheckInterpreter(ctx context.Context, s PluginSpec) (version string, err error) {
	return interpreterCheck(ctx, s, true)
}

// interpreterCheck is CheckInterpreter; it reads the version only when
// wantVersion is set or the plugin has a minimum, so a scan starts the
// interpreter once more only for the pickle scanner.
func interpreterCheck(ctx context.Context, s PluginSpec, wantVersion bool) (string, error) {
	if len(s.Command) == 0 {
		return "", nil
	}
	if _, set := s.Env["PATH"]; set {
		return "", nil // the plugin brings its own PATH; the shell's message stands
	}
	in := Interpreter(s.Command[0])
	if in == "" {
		return "", nil
	}
	what := "this script plugin"
	pickle := filepath.Base(s.Command[0]) == PickleScannerBin
	if pickle {
		what = "the pickle scanner (it reads model files)"
	}
	if !InterpreterFound(in) {
		return "", &InterpreterError{Problem: filepath.Base(in) + " not found", Fix: InstallHint(in), needs: what + " needs it"}
	}
	if !wantVersion && !pickle {
		return "", nil
	}
	version := interpreterVersion(ctx, in)
	m := pythonVersion.FindStringSubmatch(version)
	if !pickle || m == nil {
		return version, nil // a version that cannot be read is left to run: a scanner that fails still fails the scan
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	if major < 3 || (major == 3 && minor < pickleMinPython) {
		return version, &InterpreterError{Problem: filepath.Base(in) + " is " + version, Fix: InstallHint(in),
			needs: fmt.Sprintf("%s needs Python 3.%d or later", what, pickleMinPython)}
	}
	return version, nil
}

// interpreterVersion is the first line of `<interpreter> --version`; "" when
// it cannot be read.
func interpreterVersion(ctx context.Context, interpreter string) string {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, interpreter, "--version") // #nosec G204 -- the interpreter named by a scanner's first line
	// A wrapper script that starts a child keeps the output pipe open after
	// it is killed; without a wait limit the deadline above would not hold.
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		return ""
	}
	line, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	return line
}
