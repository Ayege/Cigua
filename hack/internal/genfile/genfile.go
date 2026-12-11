// Package genfile writes or checks the files a hack/ generator derives from
// a single source, so every generator has the same -check behaviour: it
// compares its output with the files on disk (it works on a dirty tree) and
// fails when one differs.
package genfile

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ayege/cigua/internal/atomicfile"
)

// Stale lists, sorted, the files whose content under root differs from
// files (path relative to root -> content), or that are missing.
func Stale(root string, files map[string][]byte) []string {
	var out []string
	for name, want := range files {
		if have, err := os.ReadFile(filepath.Join(root, name)); err != nil || !bytes.Equal(have, want) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// Write writes every file under root, creating directories as needed. Each
// file is replaced whole (internal/atomicfile), so an interrupted run leaves
// the old file or the new one, never part of one.
func Write(root string, files map[string][]byte) error {
	for name, content := range files {
		if err := write(filepath.Join(root, name), content); err != nil {
			return err
		}
	}
	return nil
}

func write(path string, content []byte) error {
	p, err := atomicfile.Create(path)
	if err != nil {
		return err
	}
	defer p.Cleanup()
	if _, err := p.Write(content); err != nil {
		return err
	}
	if err := p.Chmod(0o644); err != nil { //nolint:gosec // generated source, world-readable like the rest of the tree
		return err
	}
	return p.Replace()
}

// Main is the end of a generator's main: with check it prints each stale
// file and returns 1 when there is one (hint says what to run), else it
// writes the files. tool prefixes every message. The return value is the
// exit code.
func Main(tool, root string, check bool, files map[string][]byte, hint string) int {
	if check {
		old := Stale(root, files)
		for _, name := range old {
			fmt.Println(name + " is stale")
		}
		if len(old) > 0 {
			fmt.Fprintf(os.Stderr, "%s: %s\n", tool, hint)
			return 1
		}
		fmt.Println(tool + ": ok")
		return 0
	}
	if err := Write(root, files); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", tool, err)
		return 2
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	fmt.Println(tool+": wrote", strings.Join(names, " "))
	return 0
}
