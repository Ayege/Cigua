package app

import (
	"context"

	"github.com/ayege/cigua/core/domain"
)

// Report builds and publishes the finding for a decision an adapter made
// itself (for example a refused MCP token, CG-AG-008), so it reaches the
// same bus, reports and playbooks as detector findings. ok is false when id
// is not in the catalog.
func (uc *InspectContent) Report(ctx context.Context, id domain.DetectionID, msg string, c domain.Content, a domain.Action) (domain.Detection, domain.Finding, bool) {
	if uc.Catalog == nil {
		return domain.Detection{}, domain.Finding{}, false
	}
	if _, ok := uc.Catalog.Lookup(id); !ok {
		return domain.Detection{}, domain.Finding{}, false
	}
	d := domain.Detection{ID: id, Score: 1, Detector: "cigua-guard", Message: msg}
	f := uc.findingFor(d, c, a, uc.Clock.Now())
	_ = uc.publishOwn(ctx, c, a, f)
	return d, f, true
}

// publishOwn publishes f, a finding the guard decided itself on c with
// action a, and runs the playbooks it triggers, as Inspect does for a
// detector's findings (B502). The error is the publisher's.
func (uc *InspectContent) publishOwn(ctx context.Context, c domain.Content, a domain.Action, f domain.Finding) error {
	var err error
	if uc.Publisher != nil {
		err = uc.Publisher.Publish(ctx, f)
	}
	uc.Playbooks.Observe(ctx, c, domain.Verdict{RequestID: c.RequestID, Action: a, Findings: []domain.Finding{f}})
	return err
}
