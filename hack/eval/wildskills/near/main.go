// Command near finds the near copies of texts among other texts, by the
// measure of ADR-0086 (domain.NearSignature):
//
//	go run ./hack/eval/wildskills/near REFERENCES.tsv TEXTS.tsv OUT.tsv
//
// Both lists have one line for each text, an id and the path of its file, and
// no header. OUT gets a line for each text that has a near copy: its id and
// the id of the first reference that is one. A text is not compared with a
// reference of its own id. The files are read, and nothing of them is written.
package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/ayege/cigua/core/domain"
)

type signed struct {
	id  string
	sig domain.NearSignature
}

// signatures are those of the listed texts; one too short to have a signature is left out.
func signatures(list string) ([]signed, error) {
	b, err := os.ReadFile(list) //nolint:gosec // a list the person who runs this names
	if err != nil {
		return nil, err
	}
	var out []signed
	for line := range strings.Lines(string(b)) {
		id, path, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "\t")
		if !ok {
			return nil, fmt.Errorf("%s: a line has an id and a path", list)
		}
		raw, err := os.ReadFile(path) //nolint:gosec // the list names the files to compare
		if err != nil {
			return nil, err
		}
		if s, ok := domain.NewNearSignature(raw); ok {
			out = append(out, signed{id, s})
		}
	}
	return out, nil
}

func run(args []string) error {
	if len(args) != 3 {
		return errors.New("usage: near REFERENCES.tsv TEXTS.tsv OUT.tsv")
	}
	refs, err := signatures(args[0])
	if err != nil {
		return err
	}
	texts, err := signatures(args[1])
	if err != nil {
		return err
	}
	var out strings.Builder
	for _, t := range texts {
		for _, r := range refs {
			if r.id != t.id && t.sig.Near(r.sig) {
				fmt.Fprintf(&out, "%s\t%s\n", t.id, r.id)
				break
			}
		}
	}
	return os.WriteFile(args[2], []byte(out.String()), 0o600) //nolint:gosec // the output the person who runs this names
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
