package app

import "github.com/ayege/cigua/core/domain"

// Content attributes set by adapters.
const (
	AttrAgent     = "spiffe_id" // workload identity of the caller
	AttrSession   = "session"   // task or session id, as SessionIdentity resolved it (ADR-0044)
	AttrDirection = "direction"
	AttrProtocol  = "protocol"
	AttrPartKind  = "part_kind" // image | audio | document | file
	AttrHidden    = "hidden"    // "true" when all of the text is invisible when rendered (see Content.Hidden)
	AttrRole      = "role"      // "system" for trusted developer instructions
	// AttrProvenance is set by InspectContent (ProvenanceOf). A caller may
	// send "untrusted" to mark retrieved text and "unknown" for a prompt that
	// may hold some; any other value is replaced.
	AttrProvenance = "provenance"
	// AttrSessionSource is where AttrSession came from (domain.SessionOrigin).
	// Inbound adapters set it from the resolved session; a caller's value
	// is replaced.
	AttrSessionSource = "session_source"
)

// Multimodal catalog ids (Phase 15).
const (
	IDMediaInjection  domain.DetectionID = "CG-PI-004" // injection in an image or audio
	IDHiddenText      domain.DetectionID = "CG-PI-005" // hidden text in a document
	IDSensitiveInFile domain.DetectionID = "CG-DLP-003"
	// IDHTMLUnchecked is reported by the guard on an HTML part it inspected
	// as raw markup and no extractor checked for hidden elements.
	IDHTMLUnchecked domain.DetectionID = "CG-PI-006"
)

// deriveMultimodal adds the multimodal ids for detections on the text of a
// part (c.Attributes[AttrPartKind]: its bytes as written and what an
// extractor read from them), so policies and reports can tell an injection
// rendered in an image or hidden in a PDF from one typed by a user. The
// derived detection has the same score as the one it comes from; ids
// missing from the catalog are not derived.
func deriveMultimodal(cat *domain.Catalog, c domain.Content, dets []domain.Detection) []domain.Detection {
	kind := c.Attributes[AttrPartKind]
	if kind == "" || cat == nil {
		return dets
	}
	hidden := c.Hidden
	if c.Attributes[AttrHidden] == "true" {
		hidden = []domain.Span{{Start: 0, End: len(c.Body)}}
	}
	best := map[domain.DetectionID]domain.Detection{}
	add := func(id domain.DetectionID, from domain.Detection) {
		if _, ok := cat.Lookup(id); !ok {
			return
		}
		if b, ok := best[id]; !ok || from.Score > b.Score {
			best[id] = domain.Detection{ID: id, Score: from.Score, Detector: "cigua-multimodal",
				Message: "derived from " + string(from.ID) + " on the text of a " + kind + " part"}
		}
	}
	for _, d := range dets {
		e, _ := cat.Lookup(d.ID)
		switch e.Category {
		case domain.CategoryPromptInjection:
			if kind == string(domain.PartImage) || kind == string(domain.PartAudio) {
				add(IDMediaInjection, d)
			}
			if inHidden(d, hidden) {
				add(IDHiddenText, d)
			}
		case domain.CategorySensitiveData:
			add(IDSensitiveInFile, d)
		}
	}
	for _, id := range []domain.DetectionID{IDMediaInjection, IDHiddenText, IDSensitiveInFile} {
		if d, ok := best[id]; ok {
			dets = append(dets, d)
		}
	}
	return dets
}

// inHidden reports a detection in hidden text: one of its spans overlaps a
// hidden range, or it has no span and the content holds hidden text (it
// cannot say where it fired, so it counts as hidden).
func inHidden(d domain.Detection, hidden []domain.Span) bool {
	if len(hidden) == 0 {
		return false
	}
	if len(d.Spans) == 0 {
		return true
	}
	for _, s := range d.Spans {
		for _, h := range hidden {
			if s.Start < h.End && h.Start < s.End {
				return true
			}
		}
	}
	return false
}
