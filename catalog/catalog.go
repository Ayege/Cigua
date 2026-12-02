// Package catalog loads catalog/detections.yaml, the single source of truth
// for detection ids, into a validated domain.Catalog.
package catalog

import (
	_ "embed"
	"fmt"

	"sigs.k8s.io/yaml"

	"github.com/thureon/thureon/core/domain"
)

//go:embed detections.yaml
var detectionsYAML []byte

type file struct {
	Detections []struct {
		ID           string   `json:"id"`
		Title        string   `json:"title"`
		Category     string   `json:"category"`
		Severity     string   `json:"severity"`
		OCSFClass    int      `json:"ocsf_class"`
		OWASPLLM     []string `json:"owasp_llm"`
		OWASPAgentic []string `json:"owasp_agentic"`
		ATLAS        []string `json:"atlas"`
		Directions   []string `json:"directions"`
	} `json:"detections"`
}

// Default returns the embedded catalog. It panics only if the embedded file is
// invalid, which TestDefault prevents from ever being released.
func Default() *domain.Catalog {
	c, err := Parse(detectionsYAML)
	if err != nil {
		panic(err)
	}
	return c
}

// Parse parses catalog YAML.
func Parse(b []byte) (*domain.Catalog, error) {
	var f file
	if err := yaml.UnmarshalStrict(b, &f); err != nil {
		return nil, fmt.Errorf("catalog: %w", err)
	}
	entries := make([]domain.CatalogEntry, 0, len(f.Detections))
	for _, d := range f.Detections {
		sev, err := domain.ParseSeverity(d.Severity)
		if err != nil {
			return nil, fmt.Errorf("catalog %s: %w", d.ID, err)
		}
		dirs := make([]domain.Direction, 0, len(d.Directions))
		for _, x := range d.Directions {
			dirs = append(dirs, domain.Direction(x))
		}
		entries = append(entries, domain.CatalogEntry{
			ID: domain.DetectionID(d.ID), Title: d.Title, Category: domain.Category(d.Category),
			DefaultSeverity: sev, OCSFClass: d.OCSFClass, OWASPLLM: d.OWASPLLM,
			OWASPAgentic: d.OWASPAgentic, ATLAS: d.ATLAS, Directions: dirs,
		})
	}
	return domain.NewCatalog(entries)
}
