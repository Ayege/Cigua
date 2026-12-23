package pluginrt

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/ayege/cigua/core/domain"
)

// IndexEntry is one plugin in plugins/index.yaml.
type IndexEntry struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	Version    string `json:"version,omitempty"`
	Status     string `json:"status"`
	Detections []string
	// ADR-0019 lifecycle: support tier and owner.
	Tier  string `json:"tier,omitempty"`  // supported | community | deprecated
	Owner string `json:"owner,omitempty"` // a maintainer handle or team
	// ReportsFrom is the lowest score the detector reports at (0: unknown, or
	// it reports every score); ReadsReportFloor says it lowers that to the
	// `report_floor` attribute the guard sends. The protection review
	// flags a profile threshold below ReportsFrom of a detector that does
	// not read it: the rule never fires.
	ReportsFrom      float64 `json:"reportsFrom,omitempty"`
	ReadsReportFloor bool    `json:"readsReportFloor,omitempty"`
	// Note is the index's note: for a rejected plugin, why.
	Note string `json:"note,omitempty"`
	// ScoredAs is the detector name in the plugin's Bench scorecards (from
	// its `bench:` paths, e.g. "all-scanners" for the reference scanners).
	ScoredAs string `json:"-"`
}

// LoadIndex reads plugins/index.yaml. Unknown keys are allowed: the index
// also documents governance (upstream, license, scorecard, notes).
func LoadIndex(path string) ([]IndexEntry, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator-provided path
	if err != nil {
		return nil, err
	}
	var f struct {
		Plugins []struct {
			IndexEntry
			Detections []string `json:"detections"`
			Bench      any      `json:"bench"`
		} `json:"plugins"`
	}
	if err := yaml.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	out := make([]IndexEntry, 0, len(f.Plugins))
	for _, p := range f.Plugins {
		e := p.IndexEntry
		e.Detections = p.Detections
		e.ScoredAs = e.Name
		var first string
		switch b := p.Bench.(type) {
		case string:
			first = b
		case []any:
			if len(b) > 0 {
				first, _ = b[0].(string)
			}
		}
		if base := filepath.Base(first); strings.Contains(base, "@") {
			e.ScoredAs = base[:strings.Index(base, "@")]
		}
		out = append(out, e)
	}
	return out, nil
}

// Index statuses that decide admission (ADR-0079). Only a reference plugin
// is admitted: Cigua builds, signs, ships and scores it. Every other status
// (candidate, test-only, unpublished) is listed but not admitted yet, and a
// rejected plugin failed the bar.
const (
	StatusReference = "reference"
	StatusRejected  = "rejected"
)

// NotInIndex and NoIndex are the reasons NotAdmitted gives for a plugin the
// index does not list, and for any plugin when no index was read.
const (
	NotInIndex = "not in the plugin index"
	NoIndex    = "no plugin index was read, so Cigua cannot tell that it admits the plugin"
)

// NotAdmitted returns why index does not admit the plugin called name
// (ADR-0079), or "" when it lists it with status reference. A rejected
// entry gives the index's note; any other status says the plugin is listed
// but not admitted. The name is matched exactly, as the guard matches
// scorecards. A nil index (none read) admits nothing: the plugin is
// labelled, not trusted.
func NotAdmitted(index []IndexEntry, name string) string {
	if index == nil {
		return NoIndex
	}
	for _, e := range index {
		if e.Name != name {
			continue
		}
		switch e.Status {
		case StatusReference:
			return ""
		case StatusRejected:
			why := "rejected by the plugin index"
			if n := strings.Join(strings.Fields(e.Note), " "); n != "" {
				why += ": " + n
			}
			return why
		}
		status := e.Status
		if status == "" {
			status = "no status"
		}
		return "listed in the plugin index as " + status + ", not reference (Cigua admits only the reference plugins it ships, signs and scores)"
	}
	return NotInIndex
}

// MarkAdmission sets NotAdmitted on every plugin of c from index (nil:
// none read).
func MarkAdmission(c *Config, index []IndexEntry) {
	for i := range c.Plugins {
		c.Plugins[i].NotAdmitted = NotAdmitted(index, c.Plugins[i].Name)
	}
}

// LifecycleProblems checks the ADR-0019 rules: every plugin that is not
// rejected or test-only has an owner and a tier; at most two supported
// plugins per detection category; deprecated plugins are reported (warn).
func LifecycleProblems(entries []IndexEntry, cat *domain.Catalog) (errs, warns []string) {
	supported := map[domain.Category][]string{}
	for _, e := range entries {
		switch e.Status {
		case StatusRejected, "test-only", "candidate":
			continue
		}
		if e.Owner == "" {
			errs = append(errs, fmt.Sprintf("plugin %s has no owner (ADR-0019: a plugin without an owner is deprecated)", e.Name))
		}
		switch e.Tier {
		case "supported", "community":
		case "deprecated":
			warns = append(warns, fmt.Sprintf("plugin %s is deprecated and will be removed after one minor release", e.Name))
		default:
			errs = append(errs, fmt.Sprintf("plugin %s has tier %q (want supported, community or deprecated)", e.Name, e.Tier))
		}
		if e.Tier != "supported" || e.Kind != "Detector" {
			continue
		}
		seen := map[domain.Category]bool{}
		for _, id := range e.Detections {
			if ce, ok := cat.Lookup(domain.DetectionID(id)); ok && !seen[ce.Category] {
				seen[ce.Category] = true
				supported[ce.Category] = append(supported[ce.Category], e.Name)
			}
		}
	}
	for c, names := range supported {
		if len(names) > 2 {
			errs = append(errs, fmt.Sprintf("category %s has %d supported detector plugins %v; ADR-0019 allows at most 2", c, len(names), names))
		}
	}
	return errs, warns
}
