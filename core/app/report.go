package app

import (
	"context"

	"github.com/thureon/thureon/core/domain"
)

// Report builds and publishes the finding for a decision an adapter made
// itself (for example a refused MCP token, TH-AG-008), so it reaches the
// same bus and reports as detector findings. ok is false when id is not in
// the catalog.
func (uc *InspectContent) Report(ctx context.Context, id domain.DetectionID, msg string, c domain.Content, a domain.Action) (domain.Detection, domain.Finding, bool) {
	if uc.Catalog == nil {
		return domain.Detection{}, domain.Finding{}, false
	}
	if _, ok := uc.Catalog.Lookup(id); !ok {
		return domain.Detection{}, domain.Finding{}, false
	}
	d := domain.Detection{ID: id, Score: 1, Detector: "thureon-guard", Message: msg}
	f := uc.findingFor(d, c, a, uc.Clock.Now())
	if uc.Publisher != nil {
		_ = uc.Publisher.Publish(ctx, f)
	}
	return d, f, true
}
