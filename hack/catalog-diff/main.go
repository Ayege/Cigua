// Command catalog-diff compares the detection catalog's MITRE ATLAS
// mappings with ATLAS releases and prints what changed as Markdown, for the
// daily intel workflow's issue (B277). It reads files only; the workflow
// downloads them from mitre-atlas/atlas-data (dist/v6/ATLAS-<version>.yaml).
//
//	go run ./hack/catalog-diff -print-version
//	go run ./hack/catalog-diff -atlas LATEST.yaml [-atlas-base BASE.yaml]
//
// -print-version prints the ATLAS release the catalog follows
// (catalog/atlas-aliases.yaml). LATEST is the newest release; BASE, the one
// the catalog follows, adds renames, changed descriptions and new
// techniques to the report. Exit 0: nothing to do; 3: the report lists
// changes; 2: bad input. The catalog changes only by a reviewed pull request.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/domain"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

const (
	exitChanged = 3
	maxRelease  = 64 << 20 // ATLAS 2026.11 is 1.3 MB
	maxName     = 160      // runes of an upstream name in the report
)

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("catalog-diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	printVersion := fs.Bool("print-version", false, "print the ATLAS release the catalog follows and exit")
	latestPath := fs.String("atlas", "", "the newest ATLAS release, `FILE` in the dist/v6 format")
	basePath := fs.String("atlas-base", "", "the ATLAS release the catalog follows, `FILE` (adds renames, changed descriptions and new techniques)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *printVersion {
		fmt.Fprintln(stdout, catalog.ATLASVersion())
		return 0
	}
	if *latestPath == "" {
		fmt.Fprintln(stderr, "catalog-diff: -atlas FILE is required")
		return 2
	}
	latest, err := readRelease(*latestPath)
	if err != nil {
		fmt.Fprintln(stderr, "catalog-diff:", err)
		return 2
	}
	var base *release
	if *basePath != "" {
		b, err := readRelease(*basePath)
		if err != nil {
			fmt.Fprintln(stderr, "catalog-diff:", err)
			return 2
		}
		base = &b
	}
	rep, err := diff(mapped(catalog.Default()), catalog.ATLASVersion(), latest, base)
	if err != nil {
		fmt.Fprintln(stderr, "catalog-diff:", err)
		return 2
	}
	rep.write(stdout)
	if rep.changed() {
		return exitChanged
	}
	return 0
}

type technique struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// release is the part of an ATLAS data file the diff reads.
type release struct {
	Version    string
	Techniques map[string]technique
}

var reVersion = regexp.MustCompile(`^\d{4}\.\d{2}$`)

func readRelease(path string) (release, error) {
	f, err := os.Open(path) // #nosec G304 -- a path the workflow passes
	if err != nil {
		return release{}, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxRelease+1))
	if err != nil {
		return release{}, err
	}
	if len(b) > maxRelease {
		return release{}, fmt.Errorf("%s: larger than %d bytes", path, maxRelease)
	}
	r, err := parseRelease(b)
	if err != nil {
		return release{}, fmt.Errorf("%s: %w", path, err)
	}
	return r, nil
}

// parseRelease reads collection.version and the techniques map of an ATLAS
// data file (format 6), and refuses a file that does not look like one.
func parseRelease(b []byte) (release, error) {
	var f struct {
		Collection struct {
			Version string `json:"version"`
		} `json:"collection"`
		Techniques map[string]technique `json:"techniques"`
	}
	if err := yaml.Unmarshal(b, &f); err != nil {
		return release{}, fmt.Errorf("not an ATLAS data file: %w", err)
	}
	if !reVersion.MatchString(f.Collection.Version) {
		return release{}, fmt.Errorf("collection.version %q is not an ATLAS release such as 2026.11", f.Collection.Version)
	}
	if len(f.Techniques) == 0 {
		return release{}, errors.New("no techniques")
	}
	for id, t := range f.Techniques {
		if !catalog.IsATLASID(id) || strings.TrimSpace(t.Name) == "" {
			return release{}, fmt.Errorf("technique %q has a bad id or no name", id)
		}
	}
	return release{Version: f.Collection.Version, Techniques: f.Techniques}, nil
}

// mapped lists, for each ATLAS technique the catalog maps, the detection ids
// that map it.
func mapped(c *domain.Catalog) map[string][]string {
	m := map[string][]string{}
	for _, e := range c.All() {
		for _, id := range e.ATLAS {
			m[id] = append(m[id], string(e.ID))
		}
	}
	for _, dets := range m {
		slices.Sort(dets)
	}
	return m
}

type entry struct {
	ID, Name   string
	Was        string // the name in the base release, for a rename
	Detections []string
}

type report struct {
	Following, Latest string
	HasBase           bool
	Removed           []entry // mapped, not in the latest release
	Renamed           []entry // mapped, name changed since the base
	Changed           []entry // mapped, description changed since the base
	Added             []entry // in the latest release, not in the base
}

// changed reports whether there is something to do: a newer release, or a
// mapped technique the latest release lacks.
func (r report) changed() bool { return r.Latest != r.Following || len(r.Removed) > 0 }

func diff(mappedIDs map[string][]string, following string, latest release, base *release) (report, error) {
	if base != nil && base.Version != following {
		return report{}, fmt.Errorf("-atlas-base is ATLAS %s, but the catalog follows %s", base.Version, following)
	}
	rep := report{Following: following, Latest: latest.Version, HasBase: base != nil}
	for _, id := range slices.Sorted(maps.Keys(mappedIDs)) {
		dets := mappedIDs[id]
		now, ok := latest.Techniques[id]
		if !ok {
			e := entry{ID: id, Detections: dets}
			if base != nil {
				e.Name = base.Techniques[id].Name
			}
			rep.Removed = append(rep.Removed, e)
			continue
		}
		if base == nil {
			continue
		}
		was, ok := base.Techniques[id]
		switch {
		case !ok:
			// An id newer than the release the catalog follows: setting
			// atlas_version to the latest release, as the report says, fixes it.
		case was.Name != now.Name:
			rep.Renamed = append(rep.Renamed, entry{ID: id, Name: now.Name, Was: was.Name, Detections: dets})
		case was.Description != now.Description:
			rep.Changed = append(rep.Changed, entry{ID: id, Name: now.Name, Detections: dets})
		}
	}
	if base != nil {
		for _, id := range slices.Sorted(maps.Keys(latest.Techniques)) {
			if _, ok := base.Techniques[id]; !ok {
				rep.Added = append(rep.Added, entry{ID: id, Name: latest.Techniques[id].Name})
			}
		}
	}
	return rep, nil
}

// code renders upstream text as a code span: one line, capped, without
// backticks, so it cannot add links, mentions or Markdown to the issue.
func code(s string) string {
	s = strings.Join(strings.Fields(strings.ReplaceAll(s, "`", "")), " ")
	if r := []rune(s); len(r) > maxName {
		s = string(r[:maxName]) + "..."
	}
	if s == "" {
		return "(no name)"
	}
	return "`" + s + "`"
}

func (r report) write(w io.Writer) {
	fmt.Fprintf(w, "## MITRE ATLAS (catalog diff)\n\n")
	if !r.changed() {
		fmt.Fprintf(w, "The catalog follows ATLAS %s, the latest release; every mapped technique is in it.\n", r.Following)
		return
	}
	fmt.Fprintf(w, "The catalog follows ATLAS %s; the latest release is %s.\n", r.Following, r.Latest)
	section := func(title, todo string, es []entry, line func(entry) string) {
		if len(es) == 0 {
			return
		}
		fmt.Fprintf(w, "\n### %s\n\n%s\n\n", title, todo)
		for _, e := range es {
			fmt.Fprintf(w, "- `%s`%s\n", e.ID, line(e))
		}
	}
	section("Mapped techniques missing from "+r.Latest,
		"ATLAS moved or removed them: remap each detection, and for a move add a line to `catalog/atlas-aliases.yaml`.",
		r.Removed, func(e entry) string {
			return fmt.Sprintf(" %s, mapped by %s", code(e.Name), strings.Join(e.Detections, ", "))
		})
	section("Mapped techniques renamed since "+r.Following,
		"Update the `mitre-atlas` control title in `catalog/controls.yaml`.",
		r.Renamed, func(e entry) string {
			return fmt.Sprintf(": %s is now %s (%s)", code(e.Was), code(e.Name), strings.Join(e.Detections, ", "))
		})
	section("Mapped techniques whose description changed since "+r.Following,
		"Read each one again and check that the mapping still fits.",
		r.Changed, func(e entry) string {
			return fmt.Sprintf(" %s (%s)", code(e.Name), strings.Join(e.Detections, ", "))
		})
	section("New techniques in "+r.Latest, "Map any that a detection covers.", r.Added, func(e entry) string { return " " + code(e.Name) })
	if !r.HasBase {
		fmt.Fprintf(w, "\nWithout the release the catalog follows (`-atlas-base`), renames and new techniques are not listed.\n")
	}
	fmt.Fprintf(w, "\nThen set `atlas_version` in `catalog/atlas-aliases.yaml` and the ATLAS row of `catalog/README.md` to %s.\n", r.Latest)
}
