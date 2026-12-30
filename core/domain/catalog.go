package domain

import (
	"fmt"
	"sort"
)

// DetectionID identifies a detection in the catalog, e.g. "CG-PI-001".
type DetectionID string

// CatalogEntry is one row of catalog/detections.yaml: the single source of
// truth for detection ids, default severity and standards mappings.
type CatalogEntry struct {
	ID              DetectionID
	Title           string
	Category        Category
	DefaultSeverity Severity
	OCSFClass       int      // OCSF class_uid, e.g. 2004 Detection Finding
	OWASPLLM        []string // OWASP Top 10 for LLM Applications 2025, e.g. LLM01:2025 (kept for existing reports)
	OWASPLLM2026    []string // OWASP Top 10 for LLM Applications 2026, e.g. LLM03:2026
	OWASPAgentic    []string // OWASP Top 10 for Agentic Applications, e.g. ASI01
	ATLAS           []string // MITRE ATLAS technique ids, e.g. AML.T0051 (current ids only)
	// ATLASDeprecated maps a current ATLAS id to the older ids ATLAS renamed
	// to it, kept for one minor release (catalog/atlas-aliases.yaml).
	ATLASDeprecated map[string][]string
	ATLASVersion    string // ATLAS release the mapping follows, e.g. 2026.11
	Directions      []Direction
	// HoldsSecret marks a detection that says a file holds a secret in plain
	// text (a key, a token, a password). A file with such a finding is never
	// sent to a third party, such as the skill judge (ADR-0077).
	HoldsSecret bool
}

// ATLASIDs lists the ATLAS ids of the entry for reports: each current id
// first, then the deprecated ids it replaced.
func (e CatalogEntry) ATLASIDs() []string {
	out := make([]string, 0, len(e.ATLAS))
	for _, id := range e.ATLAS {
		out = append(out, id)
		out = append(out, e.ATLASDeprecated[id]...)
	}
	return out
}

// Catalog is an immutable, validated set of catalog entries.
type Catalog struct {
	byID map[DetectionID]CatalogEntry
	ids  []DetectionID
}

// NewCatalog validates entries and builds a catalog.
func NewCatalog(entries []CatalogEntry) (*Catalog, error) {
	c := &Catalog{byID: make(map[DetectionID]CatalogEntry, len(entries))}
	for _, e := range entries {
		if e.ID == "" {
			return nil, fmt.Errorf("catalog entry with empty id")
		}
		if _, dup := c.byID[e.ID]; dup {
			return nil, fmt.Errorf("duplicate catalog id %s", e.ID)
		}
		if e.Category == "" {
			return nil, fmt.Errorf("%s: empty category", e.ID)
		}
		if e.DefaultSeverity == SeverityUnknown {
			return nil, fmt.Errorf("%s: default severity required", e.ID)
		}
		if e.OCSFClass == 0 {
			return nil, fmt.Errorf("%s: OCSF class required", e.ID)
		}
		c.byID[e.ID] = e
		c.ids = append(c.ids, e.ID)
	}
	sort.Slice(c.ids, func(i, j int) bool { return c.ids[i] < c.ids[j] })
	return c, nil
}

// Lookup returns the entry for id.
func (c *Catalog) Lookup(id DetectionID) (CatalogEntry, bool) {
	if c == nil {
		return CatalogEntry{}, false
	}
	e, ok := c.byID[id]
	return e, ok
}

// HoldsSecret reports whether a detection says that a file holds a secret.
func (c *Catalog) HoldsSecret(id DetectionID) bool {
	e, ok := c.Lookup(id)
	return ok && e.HoldsSecret
}

// All returns every entry sorted by id.
func (c *Catalog) All() []CatalogEntry {
	out := make([]CatalogEntry, 0, len(c.ids))
	for _, id := range c.ids {
		out = append(out, c.byID[id])
	}
	return out
}

// Severity returns the default severity for id, or SeverityMedium for ids
// that are not in the catalog (unknown ids are still surfaced, never dropped).
func (c *Catalog) Severity(id DetectionID) Severity {
	if e, ok := c.Lookup(id); ok {
		return e.DefaultSeverity
	}
	return SeverityMedium
}
