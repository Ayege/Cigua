package app

import "github.com/ayege/cigua/core/domain"

// Content attributes set by adapters.
const (
	AttrAgent     = "spiffe_id" // workload identity of the caller
	AttrSession   = "session"   // task or session id, as SessionIdentity resolved it (ADR-0044)
	AttrDirection = "direction"
	AttrProtocol  = "protocol"
	AttrPartKind  = "part_kind" // image | audio | document | file
	AttrHidden    = "hidden"    // "true" for text invisible when rendered
	AttrRole      = "role"      // "system" for trusted developer instructions
	// AttrProvenance is set by InspectContent (ProvenanceOf). A caller may
	// send "untrusted" to mark retrieved text; any other value is replaced.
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
)

// deriveMultimodal adds the multimodal ids for detections on extracted text,
// so policies and reports can tell an injection rendered in an image or
// hidden in a PDF from one typed by a user. The derived detection has the
// same score as the one it comes from; ids missing from the catalog are not
// derived.
func deriveMultimodal(cat *domain.Catalog, attrs map[string]string, dets []domain.Detection) []domain.Detection {
	kind := attrs[AttrPartKind]
	if kind == "" || cat == nil {
		return dets
	}
	best := map[domain.DetectionID]domain.Detection{}
	add := func(id domain.DetectionID, from domain.Detection) {
		if _, ok := cat.Lookup(id); !ok {
			return
		}
		if b, ok := best[id]; !ok || from.Score > b.Score {
			best[id] = domain.Detection{ID: id, Score: from.Score, Detector: "cigua-multimodal",
				Message: "derived from " + string(from.ID) + " on text extracted from a " + kind + " part"}
		}
	}
	for _, d := range dets {
		e, _ := cat.Lookup(d.ID)
		switch e.Category {
		case domain.CategoryPromptInjection:
			if kind == string(domain.PartImage) || kind == string(domain.PartAudio) {
				add(IDMediaInjection, d)
			}
			if attrs[AttrHidden] == "true" {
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
