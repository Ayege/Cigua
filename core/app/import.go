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

// DetectionImportedPosture is the catalog id of an imported hardening finding
// (the importer sets the posture category, as the Kubescape reader does) whose
// tool names no catalog detection: a compliance finding, OCSF class 2003, not
// the vulnerability class of DetectionImported (B530).
const DetectionImportedPosture domain.DetectionID = "CG-EXT-002"

// ImportFindings brings the findings another tool wrote into Cigua's finding
// model (Phase 13, B282). A finding is DetectionImported, or
// DetectionImportedPosture for a hardening finding, whatever id its tool
// names: a log is unsigned, and one that names CG-AG-006 would otherwise
// pass for Cigua's own detection in the SIEM and in code scanning (B617).
// With TrustIDs (the operator's word for the file, as for Cigua's own SARIF)
// a finding takes the first catalog id its rule id and then its tags name
// (detection). It keeps the
// tool's rule id in the rule_id attribute. Its source is always
// import/<format>/<tool>, whatever the tool claims, so an imported finding
// never passes for one of Cigua's own detectors. Every text loses its format
// characters (bidirectional controls, zero-width and tag characters: they
// reorder or hide what a table shows, B533) and is capped as a record is
// (domain.Finding.Capped), as the input is untrusted.
type ImportFindings struct {
	Importer ports.FindingImporter
	Catalog  *domain.Catalog
	Clock    ports.Clock
	IDs      ports.IDGen
	// TrustIDs keeps the catalog id a log names. Off by default (B617).
	TrustIDs bool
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
		x.Tool, x.RuleID = StripInvisible(x.Tool), StripInvisible(x.RuleID)
		f := CleanFindingText(x.Finding)
		f.DetectionID = uc.detection(x)
		if (f.DetectionID == DetectionImported || f.DetectionID == DetectionImportedPosture) && f.Title == "" {
			f.Title = x.RuleID // the catalog title would say only "imported"
		}
		f.Source = domain.ImportSourcePrefix + uc.Importer.Format()
		if x.Tool != "" {
			f.Source += "/" + x.Tool
		}
		f.Action = domain.ActionFlag
		f.Attributes = maps.Clone(f.Attributes)
		if f.Attributes == nil {
			f.Attributes = map[string]string{}
		}
		f.Attributes["rule_id"] = x.RuleID
		// A location holds a namespace, a kind and a name, which an object
		// can make longer than a record's field, and a cut location no longer
		// names its object: it keeps the text bound, so FindingsOnAssets
		// still joins it (B533).
		loc := domain.CapFieldN(f.Resource.Location, domain.MaxTextBytes)
		f = enrichFinding(uc.Catalog, uc.IDs, f, f.Source, now).Capped()
		f.Resource.Location = loc
		out = append(out, f)
	}
	slices.SortStableFunc(out, func(a, b domain.Finding) int { return cmp.Compare(b.Severity, a.Severity) })
	return out, nil
}

// CleanFindingText returns f with the format characters (StripInvisible)
// removed from every text field, its attributes included, for a finding
// another program wrote: an import, a scanner's output or a finding event
// (B533). The input is not changed. Cap the result (domain.Finding.Capped).
func CleanFindingText(f domain.Finding) domain.Finding {
	for _, p := range []*string{&f.Title, &f.Message, &f.Remediation, &f.Evidence, &f.Source,
		&f.Resource.Kind, &f.Resource.Name, &f.Resource.Location} {
		*p = StripInvisible(*p)
	}
	if f.Attributes != nil {
		attrs := make(map[string]string, len(f.Attributes))
		for k, v := range f.Attributes {
			attrs[StripInvisible(k)] = StripInvisible(v)
		}
		f.Attributes = attrs
	}
	return f
}

// detection is the id of an imported finding. A hardening finding (the
// importer sets the posture category, as the Kubescape reader does) takes
// DetectionImportedPosture when the catalog holds it, else DetectionImported,
// whatever its control id says: a hardening tool's control ids are its own
// (Kubescape's C-0057), so a report whose control id is a catalog id
// (CG-PI-001) would otherwise pass a failed control off as a native detection
// in the SIEM, a PolicyReport and anything keyed on the id (B530). Another
// finding is DetectionImported, or with TrustIDs the first catalog id among
// its rule id and tags (T248, B617).
func (uc *ImportFindings) detection(x ports.ImportedFinding) domain.DetectionID {
	if x.Finding.Category == domain.CategoryPosture {
		if _, ok := uc.Catalog.Lookup(DetectionImportedPosture); ok {
			return DetectionImportedPosture
		}
		return DetectionImported
	}
	if !uc.TrustIDs {
		return DetectionImported
	}
	for _, n := range append([]string{x.RuleID}, x.Tags...) {
		if _, ok := uc.Catalog.Lookup(domain.DetectionID(n)); ok {
			return domain.DetectionID(n)
		}
	}
	return DetectionImported
}
