package app

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
)

// RuleRuntimeDecision is the Rego rule combining detections and profile into an action.
const RuleRuntimeDecision = "thureon/runtime/decision"

// InspectContent fans content out to detector plugins in parallel with
// per-detector deadlines, asks OPA for the action, and publishes findings.
// It is the single engine behind the runtime guard, Scan API, local guard and CLI.
type InspectContent struct {
	Detectors ports.DetectorRunner
	Policy    ports.PolicyDecider
	Publisher ports.FindingPublisher // optional
	Catalog   *domain.Catalog
	Clock     ports.Clock
	IDs       ports.IDGen
	// NoNormalize disables the obfuscation pre-pass (Normalize). By default
	// each detector also sees the normalized text when it differs.
	NoNormalize bool
}

type detectorOutcome struct {
	name   string
	result ports.DetectResult
	err    error
}

// Inspect returns the verdict for c under profile p.
func (uc *InspectContent) Inspect(ctx context.Context, p domain.Profile, c domain.Content) (domain.Verdict, error) {
	start := uc.Clock.Now()
	outcomes := uc.runDetectors(ctx, p, c)

	var dets []domain.Detection
	var failed []string
	byDetector := map[string]ports.DetectResult{}
	for _, o := range outcomes {
		if o.err != nil {
			failed = append(failed, o.name)
			continue
		}
		byDetector[o.name] = o.result
		for _, d := range o.result.Detections {
			if d.Detector == "" {
				d.Detector = o.name
			}
			dets = append(dets, d)
		}
	}

	input := map[string]any{
		"profile":          profileInput(p, c.Direction),
		"content":          map[string]any{"direction": string(c.Direction), "protocol": string(c.Protocol), "attributes": attrs(c.Attributes)},
		"detections":       uc.detectionsInput(dets),
		"failed_detectors": stringsToAny(failed),
	}
	v := domain.Verdict{RequestID: c.RequestID, Detections: dets, FailedDetectors: failed, Profile: p.Name}

	dec, err := uc.Policy.Decide(ctx, RuleRuntimeDecision, input)
	if err != nil {
		// Policy engine failure: apply the route's failure mode.
		if p.FailureMode(c.Direction) == domain.FailClosed {
			v.Action = domain.ActionBlock
		} else {
			v.Action = domain.ActionFlag
		}
		v.Reasons = []string{"policy error: " + err.Error()}
		v.Latency = uc.Clock.Now().Sub(start)
		return v, nil
	}
	v.Action, v.Reasons, v.DecisionID = dec.Action, dec.Reasons, dec.ID

	fired := map[string]bool{}
	for _, id := range toStrings(dec.Extra["fired"]) {
		fired[id] = true
	}
	now := uc.Clock.Now()
	for _, d := range dets {
		if !fired[string(d.ID)] {
			continue
		}
		v.Findings = append(v.Findings, uc.findingFor(d, c, v.Action, now))
	}

	if v.Action == domain.ActionRedact {
		v.Redacted = maskSpans(c.Body, dets, fired)
		if v.Redacted == nil {
			v.Redacted = pickRedaction(byDetector, fired)
		}
		if v.Redacted == nil {
			// No detector could redact: never pass unredacted content through.
			v.Action = domain.ActionBlock
			v.Reasons = append(v.Reasons, "redaction requested but no detector returned redacted content")
		}
	}
	if uc.Publisher != nil && len(v.Findings) > 0 {
		if err := uc.Publisher.Publish(ctx, v.Findings...); err != nil {
			v.Reasons = append(v.Reasons, "publish failed: "+err.Error())
		}
	}
	v.Latency = uc.Clock.Now().Sub(start)
	return v, nil
}

func (uc *InspectContent) runDetectors(ctx context.Context, p domain.Profile, c domain.Content) []detectorOutcome {
	var selected []ports.DetectorRef
	for _, ref := range uc.Detectors.Detectors() {
		if !directionsInclude(ref.Directions, c.Direction) {
			continue
		}
		if !anyEnabled(p, ref.Detections) {
			continue
		}
		selected = append(selected, ref)
	}
	timeout := p.DetectorTimeout
	if timeout <= 0 {
		timeout = 200 * time.Millisecond
	}
	out := make([]detectorOutcome, len(selected))
	var wg sync.WaitGroup
	for i, ref := range selected {
		wg.Add(1)
		go func(i int, name string) {
			defer wg.Done()
			dctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			done := make(chan detectorOutcome, 1)
			go func() {
				r, err := detectNormalized(dctx, uc.Detectors, name, c, !uc.NoNormalize)
				done <- detectorOutcome{name: name, result: r, err: err}
			}()
			select {
			case o := <-done:
				out[i] = o
			case <-dctx.Done():
				out[i] = detectorOutcome{name: name, err: fmt.Errorf("detector %s: %w", name, dctx.Err())}
			}
		}(i, ref.Name)
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

func anyEnabled(p domain.Profile, ids []domain.DetectionID) bool {
	if len(ids) == 0 {
		return true
	}
	for _, id := range ids {
		if p.Rule(id).Enabled {
			return true
		}
	}
	return false
}

func (uc *InspectContent) detectionsInput(dets []domain.Detection) []any {
	out := make([]any, 0, len(dets))
	for _, d := range dets {
		e, _ := uc.Catalog.Lookup(d.ID)
		out = append(out, map[string]any{
			"id":       string(d.ID),
			"score":    d.Score,
			"detector": d.Detector,
			"severity": uc.Catalog.Severity(d.ID).String(),
			"category": string(e.Category),
		})
	}
	return out
}

func (uc *InspectContent) findingFor(d domain.Detection, c domain.Content, a domain.Action, now time.Time) domain.Finding {
	e, ok := uc.Catalog.Lookup(d.ID)
	title := e.Title
	if !ok {
		title = string(d.ID)
	}
	return domain.Finding{
		ID:          uc.IDs.NewID(),
		DetectionID: d.ID,
		Title:       title,
		Category:    e.Category,
		Severity:    uc.Catalog.Severity(d.ID),
		Score:       d.Score,
		Source:      d.Detector,
		Resource:    domain.Resource{Kind: "content", Name: string(c.Direction), Location: c.Attributes["route"]},
		Message:     d.Message,
		Evidence:    excerpt(c.Body, d.Spans, e.Category),
		Action:      a,
		Time:        now,
		Attributes: map[string]string{
			"request_id": c.RequestID,
			"direction":  string(c.Direction),
			"protocol":   string(c.Protocol),
			"model":      c.Attributes["model"],
			"agent":      c.Attributes["spiffe_id"],
		},
	}
}

func pickRedaction(byDetector map[string]ports.DetectResult, fired map[string]bool) []byte {
	for _, name := range sortedKeys(byDetector) {
		r := byDetector[name]
		if len(r.Redacted) == 0 {
			continue
		}
		for _, d := range r.Detections {
			if fired[string(d.ID)] {
				return r.Redacted
			}
		}
	}
	return nil
}

func attrs(m map[string]string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// maskSpans replaces the spans of fired detections with "[REDACTED]". It
// returns nil when a fired detection has no spans (cannot be localized).
func maskSpans(body []byte, dets []domain.Detection, fired map[string]bool) []byte {
	mask := make([]bool, len(body))
	any := false
	for _, d := range dets {
		if !fired[string(d.ID)] {
			continue
		}
		if len(d.Spans) == 0 {
			return nil
		}
		for _, s := range d.Spans {
			for i := max(0, s.Start); i < min(len(body), s.End); i++ {
				mask[i] = true
				any = true
			}
		}
	}
	if !any {
		return nil
	}
	out := make([]byte, 0, len(body))
	in := false
	for i, b := range body {
		if mask[i] {
			if !in {
				out = append(out, "[REDACTED]"...)
				in = true
			}
			continue
		}
		in = false
		out = append(out, b)
	}
	return out
}
