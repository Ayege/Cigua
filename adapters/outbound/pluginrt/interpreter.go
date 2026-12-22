package pluginrt

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
		return "install Python 3 (Debian or Ubuntu: apt install python3; macOS: brew install python; Alpine: apk add python3; Windows: winget install Python.Python.3.13), or run the container image, which has it"
	}
	return "install " + filepath.Base(interpreter)
}

// missingInterpreter is the error for a script plugin whose interpreter is
// not on the machine, said plainly instead of the shell's "exit status 127".
// It returns nil when the interpreter is there, or the command is no script.
func missingInterpreter(s PluginSpec) error {
	if len(s.Command) == 0 {
		return nil
	}
	if _, set := s.Env["PATH"]; set {
		return nil // the plugin brings its own PATH; the shell's message stands
	}
	in := Interpreter(s.Command[0])
	if in == "" || InterpreterFound(in) {
		return nil
	}
	what := "this script plugin"
	if filepath.Base(s.Command[0]) == PickleScannerBin {
		what = "the pickle scanner (it reads model files)"
	}
	return fmt.Errorf("%s not found: %s needs it, so nothing it reads was checked. Fix: %s", filepath.Base(in), what, InstallHint(in))
}
