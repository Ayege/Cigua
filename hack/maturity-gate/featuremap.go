package main

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ayege/cigua/adapters/outbound/pluginrt"
)

// The feature map's plugin column must agree with the plugin index
// (ADR-0079): a plugin the index rejects is named only under "Compared, not
// admitted", and a plugin named under "Shipped" is a reference plugin. The
// check reads docs/feature-map.md and the same table in the design skill
// (thureon.skill, thureon/SKILL.md).

// Part labels of a plugin cell, in bold.
const (
	partShipped  = "Shipped:"
	partCompared = "Compared, not admitted"
)

// displayNames maps the names prose uses for index entries to those entries,
// so a plain mention counts as a backticked index name does.
var displayNames = map[string]string{
	"LLM Guard":      "llm-guard",
	"Llama Guard":    "llama-guard",
	"LlamaFirewall":  "llamafirewall",
	"Prompt Guard 2": "llamafirewall",
	"CodeShield":     "llamafirewall",
	"AlignmentCheck": "llamafirewall",
	"Gitleaks":       "gitleaks",
}

var backticked = regexp.MustCompile("`([a-z0-9][a-z0-9-]*)`")

// featureMapProblems checks the feature-map tables of the repository.
func featureMapProblems(root string, index []pluginrt.IndexEntry) ([]string, error) {
	var out []string
	if b, err := os.ReadFile(filepath.Join(root, "docs", "feature-map.md")); err == nil { // #nosec G304 -- repository file
		out = append(out, planProblems("docs/feature-map.md", string(b), index)...)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	skill, err := skillText(filepath.Join(root, "thureon.skill"))
	if err != nil {
		return nil, err
	}
	if skill != "" {
		out = append(out, planProblems("thureon.skill:thureon/SKILL.md", skill, index)...)
	}
	return out, nil
}

// skillText returns thureon/SKILL.md of the skill archive at path ("" when
// there is no archive).
func skillText(path string) (string, error) {
	z, err := zip.OpenReader(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer func() { _ = z.Close() }()
	for _, f := range z.File {
		if f.Name != "thureon/SKILL.md" {
			continue
		}
		r, err := f.Open()
		if err != nil {
			return "", err
		}
		defer func() { _ = r.Close() }()
		b, err := io.ReadAll(io.LimitReader(r, 1<<20))
		return string(b), err
	}
	return "", fmt.Errorf("%s: no thureon/SKILL.md", path)
}

// planProblems checks the plugin column (the fifth) of every module row
// (first cell M...) of the markdown tables in text.
func planProblems(name, text string, index []pluginrt.IndexEntry) []string {
	status := map[string]string{}
	for _, e := range index {
		status[e.Name] = e.Status
	}
	var out []string
	for _, line := range strings.Split(text, "\n") {
		cells := strings.Split(strings.Trim(strings.TrimSpace(line), "|"), "|")
		if len(cells) < 5 || !strings.HasPrefix(strings.TrimSpace(cells[0]), "M") {
			continue
		}
		row := strings.TrimSpace(cells[0])
		for _, part := range splitParts(cells[4]) {
			for _, n := range namesIn(part.text) {
				st, ok := status[n]
				switch {
				case !ok:
				case st == pluginrt.StatusRejected && part.label != partCompared:
					out = append(out, fmt.Sprintf("%s: row %s names %s, which plugins/index.yaml rejects, outside \"%s\" (ADR-0079)", name, row, n, partCompared))
				case part.label == partShipped && st != "reference":
					out = append(out, fmt.Sprintf("%s: row %s lists %s as shipped, but plugins/index.yaml has it as %s", name, row, n, st))
				}
			}
		}
	}
	return out
}

type part struct{ label, text string }

// splitParts cuts a plugin cell at its bold labels ("**Shipped:**",
// "**Candidates meeting the bar:**", "**Compared, not admitted ...:**").
// Text before the first label has no label.
func splitParts(cell string) []part {
	var out []part
	label := ""
	for {
		i := strings.Index(cell, "**")
		if i < 0 {
			break
		}
		j := strings.Index(cell[i+2:], "**")
		if j < 0 {
			break
		}
		out = append(out, part{label, cell[:i]})
		bold := cell[i+2 : i+2+j]
		label = ""
		for _, l := range []string{partShipped, partCompared, "Candidates"} {
			if strings.HasPrefix(bold, l) {
				label = l
			}
		}
		cell = cell[i+2+j+2:]
	}
	return append(out, part{label, cell})
}

// namesIn returns the index names a part mentions: backticked names and
// the display names of displayNames.
func namesIn(text string) []string {
	var out []string
	for _, m := range backticked.FindAllStringSubmatch(text, -1) {
		out = append(out, m[1])
	}
	for display, n := range displayNames {
		if regexp.MustCompile(`\b` + regexp.QuoteMeta(display) + `\b`).MatchString(text) {
			out = append(out, n)
		}
	}
	return out
}
