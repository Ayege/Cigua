// Command benchcharts draws the README's benchmark charts from
// bench/reports/charts.json, as SVG files in docs/assets/charts/, one for a
// light page and one for a dark page. Every number in charts.json carries
// the text it was copied from in its report; the command refuses to draw
// when that text is not in the report, or when the percentage it shows is
// not n/of, so a chart cannot drift from the report it cites.
//
//	go run ./hack/benchcharts          # write the charts
//	go run ./hack/benchcharts -check   # fail when a chart is stale
//
// Standard library and the repository's own packages.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ayege/cigua/hack/internal/genfile"
)

// dataFile holds the numbers, relative to the repository root.
const dataFile = "bench/reports/charts.json"

// outDir holds the generated charts, relative to the repository root.
const outDir = "docs/assets/charts"

// data is the content of charts.json.
type data struct {
	Charts []chart `json:"charts"`
}

// chart is one figure: groups of two bars (before and after) on one
// percentage axis, with the other tools as dashed reference lines.
type chart struct {
	Name     string    `json:"name"`
	Title    string    `json:"title"`
	Subtitle []string  `json:"subtitle"`
	Source   string    `json:"source"`
	Series   [2]string `json:"series"`
	RefKey   string    `json:"refKey"`
	Axis     axis      `json:"axis"`
	Groups   []group   `json:"groups"`
	Notes    []string  `json:"notes"`
}

type axis struct {
	Max  int `json:"max"`
	Step int `json:"step"`
}

type group struct {
	Title  string `json:"title"`
	Better string `json:"better"`
	Before value  `json:"before"`
	After  value  `json:"after"`
	Refs   []ref  `json:"refs"`
}

// value is a count out of a total, and the report text it comes from.
type value struct {
	N     int    `json:"n"`
	Of    int    `json:"of"`
	Quote string `json:"quote"`
}

type ref struct {
	Name string `json:"name"`
	value
}

func (v value) pct() float64 { return 100 * float64(v.N) / float64(v.Of) }

func main() {
	root := flag.String("root", ".", "repository root")
	check := flag.Bool("check", false, "write nothing; exit 1 when a chart is stale")
	flag.Parse()
	files, err := generate(*root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "benchcharts: %v\n", err)
		os.Exit(1)
	}
	os.Exit(genfile.Main("benchcharts", *root, *check, files, "run `go run ./hack/benchcharts`"))
}

// generate reads charts.json, checks every number against its report and
// returns the SVG files, keyed by their path under the root.
func generate(root string) (map[string][]byte, error) {
	b, err := os.ReadFile(filepath.Join(root, dataFile))
	if err != nil {
		return nil, err
	}
	var d data
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("%s: %w", dataFile, err)
	}
	files := map[string][]byte{}
	for _, c := range d.Charts {
		if err := verify(root, c); err != nil {
			return nil, fmt.Errorf("%s: %w", c.Name, err)
		}
		for _, t := range themes {
			files[filepath.ToSlash(filepath.Join(outDir, c.Name+t.suffix+".svg"))] = draw(c, t)
		}
	}
	return files, nil
}
