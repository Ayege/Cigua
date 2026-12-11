package app

import (
	"cmp"
	"context"
	"io"
	"maps"
	"slices"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// DetectionImported is the catalog id of an imported finding whose tool
// names no catalog detection (catalog/detections.yaml, B282).
const DetectionImported domain.DetectionID = "CG-EXT-001"

// ImportFindings brings the findings another tool wrote into Cigua's finding
// model (Phase 13, B282). A finding takes the first catalog id its tool
// names, its rule id and then its tags, or DetectionImported, and keeps the
// tool's rule id in the rule_id attribute. Its source is always
// import/<format>/<tool>, whatever the tool claims, so an imported finding
// never passes for one of Cigua's own detectors. Every text is capped as a
// record is (domain.Finding.Capped), as the input is untrusted.
type ImportFindings struct {
	Importer ports.FindingImporter
	Catalog  *domain.Catalog
	Clock    ports.Clock
	IDs      ports.IDGen
}

// Import reads r and returns its findings, the most severe first.
func (uc *ImportFindings) Import(ctx context.Context, r io.Reader) ([]domain.Finding, error) {
	in, err := uc.Importer.Import(ctx, r)
	if err != nil {
		return nil, err
	}
	now := uc.Clock.Now()
	out := make([]domain.Finding, 0, len(in))
	for _, x := range in {
		f := x.Finding
		f.DetectionID = uc.detection(x)
		if f.DetectionID == DetectionImported && f.Title == "" {
			f.Title = x.RuleID // the catalog title would say only "imported"
		}
		f.Source = "import/" + uc.Importer.Format()
		if x.Tool != "" {
			f.Source += "/" + x.Tool
		}
		f.Action = domain.ActionFlag
		f.Attributes = maps.Clone(f.Attributes)
		if f.Attributes == nil {
			f.Attributes = map[string]string{}
		}
		f.Attributes["rule_id"] = x.RuleID
		out = append(out, enrichFinding(uc.Catalog, uc.IDs, f, f.Source, now).Capped())
	}
	slices.SortStableFunc(out, func(a, b domain.Finding) int { return cmp.Compare(b.Severity, a.Severity) })
	return out, nil
}

// detection is the first catalog id among the rule id and tags of x.
func (uc *ImportFindings) detection(x ports.ImportedFinding) domain.DetectionID {
	for _, n := range append([]string{x.RuleID}, x.Tags...) {
		if _, ok := uc.Catalog.Lookup(domain.DetectionID(n)); ok {
			return domain.DetectionID(n)
		}
	}
	return DetectionImported
}
