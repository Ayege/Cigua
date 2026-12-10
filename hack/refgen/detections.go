package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ayege/cigua/adapters/present/ocsf"
	"github.com/ayege/cigua/catalog"
	"github.com/ayege/cigua/core/domain"
)

const catalogFile = "catalog/detections.yaml"

func codes(ids []string) string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = code(id)
	}
	return strings.Join(out, ", ")
}

// atlasCell lists the current ATLAS ids, each followed by the ids ATLAS
// renamed to it.
func atlasCell(e domain.CatalogEntry) string {
	out := make([]string, len(e.ATLAS))
	for i, id := range e.ATLAS {
		out[i] = code(id)
		if old := e.ATLASDeprecated[id]; len(old) > 0 {
			out[i] += " (was " + codes(old) + ")"
		}
	}
	return strings.Join(out, ", ")
}

func detectionsPage(root string) ([]byte, error) {
	raw, err := os.ReadFile(filepath.Join(root, catalogFile))
	if err != nil {
		return nil, err
	}
	cat, err := catalog.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", catalogFile, err)
	}
	b := page("Detection catalog", link(catalogFile)+" (with "+link("catalog/atlas-aliases.yaml")+")",
		"Every detection id, grouped by category: its default severity, the directions it applies to, "+
			"the OCSF class of its findings and its OWASP and MITRE ATLAS mappings. Profiles, plugins, "+
			"posture rules and reports all use these ids. `cigua catalog` prints the same list. MITRE ATLAS "+
			"ids follow ATLAS "+catalog.ATLASVersion()+".")
	var order []domain.Category
	byCat := map[domain.Category][]domain.CatalogEntry{}
	for _, e := range cat.All() {
		if byCat[e.Category] == nil {
			order = append(order, e.Category)
		}
		byCat[e.Category] = append(byCat[e.Category], e)
	}
	for _, c := range order {
		fmt.Fprintf(b, "## %s\n\n", c)
		var rows [][]string
		for _, e := range byCat[c] {
			dirs := make([]string, len(e.Directions))
			for i, d := range e.Directions {
				dirs[i] = string(d)
			}
			directions := codes(dirs)
			if directions == "" {
				directions = "any"
			}
			rows = append(rows, []string{code(string(e.ID)), cell(e.Title), e.DefaultSeverity.String(), directions,
				fmt.Sprintf("%d %s", e.OCSFClass, ocsf.ClassName(e.OCSFClass)),
				codes(e.OWASPLLM), codes(e.OWASPLLM2026), codes(e.OWASPAgentic), atlasCell(e)})
		}
		table(b, []string{"ID", "Title", "Severity", "Directions", "OCSF class", "OWASP LLM 2025", "OWASP LLM 2026",
			"OWASP Agentic", "MITRE ATLAS"}, rows)
		b.WriteString("\n")
	}
	return []byte(strings.TrimSuffix(b.String(), "\n")), nil
}
