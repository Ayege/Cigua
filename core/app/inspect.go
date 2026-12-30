package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// RuleRuntimeDecision is the Rego rule combining detections and profile into an action.
const RuleRuntimeDecision = "cigua/runtime/decision"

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
	// Quality reports the measured quality of a detector for an id
	// (ADR-0018); verdicts carry it for every finding. Optional.
	Quality func(detector string, id domain.DetectionID) (domain.DetectorQuality, bool)
	// Decisions records every inspection verdict (ADR-0029). Optional.
	Decisions *DecisionLog
	// ShadowObserver, if set, is told the outcome of every shadow
	// evaluation (ADR-0035): "agree", "disagree" or "error". For metrics.
	ShadowObserver func(detector, outcome string)
	// ShadowRoll returns a number in [0, 100) to sample shadow detectors
	// with ShadowPercent set (default math/rand). Tests replace it.
	ShadowRoll func() int
	// Sessions assesses turns across a session (ADR-0036) for profiles
	// that turn it on. Optional.
	Sessions *AssessSession
	// Flow records the values of untrusted content per agent session for
	// information-flow control (ADR-0016). It must be the tracker that
	// DecideToolCall assesses with. Optional.
	Flow *ProvenanceTracker
	// AgentPolicy resolves the AgentPolicy of an agent identity, for whether a
	// prompt-injection finding can restrict a session (ADR-0088). Set it only
	// where this process decides the agents' tool calls with Flow. Nil: such a
	// finding takes the profile's action.
	AgentPolicy func(agent string) (domain.AgentPolicy, bool)
	// Playbooks run the response playbooks (Phase 18.6) that a verdict's
	// findings trigger. Optional.
	Playbooks *Playbooks

	shadowWG sync.WaitGroup
}

type detectorOutcome struct {
	name   string
	result ports.DetectResult
	err    error
}

// errLateAnswer marks a detector answer received at or after its deadline.
// A plugin that gives up at its own deadline may answer "nothing found", and
// that answer can win the race against the guard's timer, so a late answer
// is a failure (the failure mode applies), never a clean result. What it did
// find still counts: it can only make the verdict stricter.
var errLateAnswer = errors.New("answered at or after the detector deadline")

// collectOutcomes gathers the detections of the detectors that answered,
// the detectors that failed and the coverage gaps of those that answered
// in part (ADR-0046). A detector with a gap that no other detector covers is
// also failed, so the route's failure mode applies, but its detections count,
// like a late answer's and those of the windows that answered when another
// failed.
// Detections of an id pinned to another detector do not count.
func collectOutcomes(p domain.Profile, pins map[domain.DetectionID]string, outcomes []detectorOutcome) (dets []domain.Detection, failed []string, gaps []domain.CoverageGap) {
	cover := &gapCover{profile: p, pins: pins, by: checkedIDs(pins, outcomes)}
	for _, o := range outcomes {
		if o.err != nil {
			failed = append(failed, o.name)
			if !errors.Is(o.err, errLateAnswer) && !errors.Is(o.err, errWindowFailed) {
				continue
			}
		}
		for _, d := range o.result.Detections {
			if d.Detector == "" {
				d.Detector = o.name
			}
			if counts(pins, d.ID, d.Detector) {
				dets = append(dets, d)
			}
		}
		if g, ok := coverageGap(p, pins, o.name, o.result); ok {
			parts := cover.split(g, o.result)
			gaps = append(gaps, parts...)
			if o.err == nil && len(parts[0].CoveredBy) == 0 {
				failed = append(failed, o.name)
			}
		}
	}
	return dets, failed, gaps
}

// Inspect returns the verdict for c under profile p. Every inspection is
// labelled with ProvenanceOf, and its values are recorded for
// information-flow control before any detector runs, whatever the verdict:
// the agent may see the content even when a detector misses it. Untrusted
// content whose values could not be recorded is blocked (fail closed): a
// later tool call could not be traced back to it.
func (uc *InspectContent) Inspect(ctx context.Context, p domain.Profile, c domain.Content) (domain.Verdict, error) {
	return uc.inspectRecorded(ctx, p, c, nil)
}

// inspectRecorded is Inspect for content whose body is parts joined by
// PartSeparator (InspectParts); parts is nil for any other content. The
// parts are singled out before the verdict is recorded, and never when the
// values could not be recorded.
func (uc *InspectContent) inspectRecorded(ctx context.Context, p domain.Profile, c domain.Content, parts []string) (domain.Verdict, error) {
	c = labelProvenance(c)
	obsErr := uc.Flow.observe(ctx, c)
	v, err := uc.inspect(ctx, p, c)
	if err != nil {
		return v, err
	}
	if obsErr != nil {
		v = provenanceFailed(c, v, obsErr)
	} else {
		v = uc.localize(ctx, p, c, parts, v)
	}
	if uc.Publisher != nil && len(v.Findings) > 0 {
		if err := uc.Publisher.Publish(ctx, v.Findings...); err != nil {
			v.Reasons = append(v.Reasons, "publish failed: "+err.Error())
		}
	}
	e := inspectionEvent(c, v)
	if obsErr != nil {
		e.ProvenanceError = "record"
	}
	uc.Decisions.Record(ctx, e)
	uc.Playbooks.Observe(ctx, c, v)
	uc.shadow(ctx, p, c, v)
	return v, nil
}

// provenanceFailed applies the fail-closed rule for content whose values
// could not be recorded: untrusted content is blocked; user and trusted
// content keeps its verdict with a reason (explained mode will not see its
// values, so it can only hold more calls).
func provenanceFailed(c domain.Content, v domain.Verdict, err error) domain.Verdict {
	v.Fault = cmp.Or(v.Fault, "flow state")
	if c.Attributes[AttrProvenance] != string(domain.ProvUntrusted) {
		v.Reasons = append(v.Reasons, "flow state could not be recorded for this input: "+err.Error())
		return v
	}
	if v.Action < domain.ActionBlock {
		v.Action, v.Control = domain.ActionBlock, domain.ControlFlow
	}
	v.Reasons = append(v.Reasons, "flow state could not be recorded for untrusted content; blocked (fail closed): "+err.Error())
	return v
}

func (uc *InspectContent) inspect(ctx context.Context, p domain.Profile, c domain.Content) (domain.Verdict, error) {
	start := uc.Clock.Now()
	c.Attributes = withProfileAttributes(p, c.Attributes)
	// Pins are checked against the refs of this inspection, not when the
	// profile resolved: a plugin's ids and directions arrive with its
	// Describe, which can answer after the guard started.
	// An admitted-only profile sends a refused detector no traffic; what
	// only it would check is unchecked, so the failure mode applies
	// (ADR-0079).
	refs, refused := admittedRefs(p, uc.Detectors.Detectors())
	pins := pinned(p, refs, c.Direction)
	outcomes := uc.runSelected(ctx, p, c, detectorsFor(refs, p, c, false, pins))

	dets, failed, gaps := collectOutcomes(p, pins, outcomes)
	rgaps, rfailed, refusedWhy := refusedGaps(uc.Catalog, p, c, pins, refs, refused)
	gaps, failed = append(gaps, rgaps...), append(failed, rfailed...)

	dets = deriveMultimodal(uc.Catalog, c, dets)
	sdets, turn, serr := uc.Sessions.Assess(ctx, p, c, dets)
	dets = append(dets, sdets...)

	inj := uc.injectionRules(p, c, dets)
	input := uc.decisionInput(inj.profile, c, dets, failed)
	input.Session = sessionInput(turn)
	v := domain.Verdict{RequestID: c.RequestID, Detections: dets, FailedDetectors: failed, Gaps: gaps, Profile: p.Name}

	dec, err := uc.Policy.Decide(ctx, RuleRuntimeDecision, input.asMap())
	if err != nil {
		// Policy engine failure: apply the route's failure mode.
		v.Fault = "policy engine"
		if p.FailureMode(c.Direction) == domain.FailClosed {
			v.Action = domain.ActionBlock
		} else {
			v.Action = domain.ActionFlag
		}
		v.Reasons = append(append([]string{"policy error: " + err.Error()}, gapReasons(gaps)...), refusedWhy...)
		v.Latency = uc.Clock.Now().Sub(start)
		return v, nil
	}
	v.Action, v.Reasons, v.DecisionID = dec.Action, dec.Reasons, dec.ID
	v.Reasons = append(append(v.Reasons, gapReasons(gaps)...), refusedWhy...)
	if serr != nil {
		v.Fault = "session store"
		v.Reasons = append(v.Reasons, serr.Error())
	}

	fired := map[string]bool{}
	for _, id := range toStrings(dec.Extra["fired"]) {
		fired[id] = true
	}
	uc.restrict(ctx, c, inj, fired, &v)
	now := uc.Clock.Now()
	for _, d := range dets {
		if !fired[string(d.ID)] {
			continue
		}
		act := v.Action
		if act == domain.ActionRedact && inj.flagsOnly(d.ID) {
			act = domain.ActionFlag // recorded; the redaction is for another finding
		}
		v.Findings = append(v.Findings, uc.findingFor(d, c, act, now))
	}

	if len(v.Findings) > 0 {
		// Probabilistic controls decided (ADR-0018); say how good they are.
		v.Control = domain.ControlDetector
		for i := range v.Findings {
			f := &v.Findings[i]
			f.Attributes["control"] = domain.ControlDetector
			if uc.Quality == nil {
				continue
			}
			q, ok := uc.Quality(f.Source, f.DetectionID)
			if !ok {
				continue
			}
			if v.Coverage == nil {
				v.Coverage = map[domain.DetectionID]domain.DetectorQuality{}
			}
			v.Coverage[f.DetectionID] = q
			f.Attributes["coverage_status"] = q.Status
			if !q.NoRecall {
				f.Attributes["measured_recall"] = strconv.FormatFloat(q.Recall, 'f', 4, 64)
			}
			if !q.NoFPR {
				f.Attributes["measured_fpr"] = strconv.FormatFloat(q.FPR, 'f', 4, 64)
			}
		}
	}
	if v.Action == domain.ActionRedact {
		// Redaction is the guard's (ADR-0046): it masks the fired spans
		// itself and never forwards a detector's redacted body. A fired
		// detection with no span cannot be masked, and a body a plugin
		// rewrote cannot show it removed the match, so the content is blocked.
		maps.DeleteFunc(fired, func(id string, _ bool) bool { return inj.flagsOnly(domain.DetectionID(id)) })
		if spans, all := firedSpans(c.Body, dets, fired); all {
			v.Redacted = maskSpans(c.Body, spans)
		}
		if v.Redacted == nil {
			// The redaction cannot be honoured: never pass unredacted content through.
			v.Action = domain.ActionBlock
			v.Reasons = append(v.Reasons, "redaction requested but a fired detection has no span the guard can mask")
		}
	}
	if err := uc.Sessions.Record(ctx, turn, c, dets, v); err != nil {
		v.Fault = cmp.Or(v.Fault, "session store")
		v.Reasons = append(v.Reasons, err.Error())
	}
	v.Latency = uc.Clock.Now().Sub(start)
	return v, nil
}

// decisionInput is the input of the runtime decision rule, without a session.
func (uc *InspectContent) decisionInput(p domain.Profile, c domain.Content, dets []domain.Detection, failed []string) RuntimeInput {
	return RuntimeInput{
		Profile: newRuntimeProfileInput(p, c.Direction),
		Content: ContentInput{Direction: string(c.Direction), Protocol: string(c.Protocol), Attributes: c.Attributes,
			Bytes: len(c.Body), WindowBytes: WindowBytes},
		Detections:      uc.detectionsInput(dets),
		FailedDetectors: failed,
	}
}

// detectorsFor returns the live (shadow false) or shadow detectors of
// refs that apply to c under p: those with an enabled id that is not pinned
// to another detector (pins).
func detectorsFor(refs []ports.DetectorRef, p domain.Profile, c domain.Content, shadow bool, pins map[domain.DetectionID]string) []ports.DetectorRef {
	var selected []ports.DetectorRef
	for _, ref := range refs {
		if ref.Shadow != shadow || !directionsInclude(ref.Directions, c.Direction) || !serves(p, pins, ref) {
			continue
		}
		selected = append(selected, ref)
	}
	return selected
}

func (uc *InspectContent) runSelected(ctx context.Context, p domain.Profile, c domain.Content, selected []ports.DetectorRef) []detectorOutcome {
	// Windowed content gets proportionally more time, up to a cap.
	budget := detectorTimeout(p) * time.Duration(deadlineFactor(len(c.Body)))
	out := make([]detectorOutcome, len(selected))
	var wg sync.WaitGroup
	// The programs of a tool call are read once, by the first detector that
	// asks, and in its time.
	view := sync.OnceValue(func() domain.Content { return programView(c) })
	for i, ref := range selected {
		wg.Add(1)
		go func(i int, name string) {
			defer wg.Done()
			deadline := uc.Clock.Now().Add(budget)
			dctx, cancel := ports.WithDetectorDeadline(ctx, budget)
			defer cancel()
			done := make(chan detectorOutcome, 1)
			go func() {
				c := c
				if judgesByForm(ref) {
					c = view()
				}
				r, err := detectWindowed(dctx, uc.Detectors, name, c, !uc.NoNormalize)
				done <- detectorOutcome{name: name, result: r, err: err}
			}()
			select {
			case o := <-done:
				if o.err == nil && !uc.Clock.Now().Before(deadline) {
					o.err = fmt.Errorf("detector %s: %w", name, errLateAnswer)
				}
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

// serves reports whether ref implements an id that p enables and pins does
// not give to another detector; a detector that names no ids serves all.
func serves(p domain.Profile, pins map[domain.DetectionID]string, ref ports.DetectorRef) bool {
	if len(ref.Detections) == 0 {
		return true
	}
	for _, id := range ref.Detections {
		if p.Rule(id).Enabled && counts(pins, id, ref.Name) {
			return true
		}
	}
	return false
}

func (uc *InspectContent) detectionsInput(dets []domain.Detection) []DetectionInput {
	out := make([]DetectionInput, len(dets))
	for i, d := range dets {
		e, _ := uc.Catalog.Lookup(d.ID)
		out[i] = DetectionInput{ID: string(d.ID), Score: d.Score, Detector: d.Detector,
			Severity: uc.Catalog.Severity(d.ID).String(), Category: string(e.Category)}
	}
	return out
}

func (uc *InspectContent) findingFor(d domain.Detection, c domain.Content, a domain.Action, now time.Time) domain.Finding {
	e, ok := uc.Catalog.Lookup(d.ID)
	title := e.Title
	if !ok {
		title = string(d.ID)
	}
	// Model, agent, session, route and request id come from the request:
	// capped where they enter the record.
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
			AttrAgent:    c.Attributes[AttrAgent],
			AttrSession:  c.Attributes[AttrSession],
		},
	}.Capped()
}

// withProfileAttributes returns a copy of attrs with the attributes the
// profile owns: topics (a caller-supplied value wins, for per-request topic
// checks) and the exfiltration allowlist (always the profile's, so a caller
// can never allowlist its own exfiltration host).
func withProfileAttributes(p domain.Profile, attrs map[string]string) map[string]string {
	out := make(map[string]string, len(attrs)+4)
	for k, v := range attrs {
		out[k] = v
	}
	if len(p.BlockedTopics) > 0 && out["blocked_topics"] == "" {
		out["blocked_topics"] = strings.Join(p.BlockedTopics, ",")
	}
	if len(p.AllowedTopics) > 0 && out["allowed_topics"] == "" {
		out["allowed_topics"] = strings.Join(p.AllowedTopics, ",")
	}
	delete(out, AttrAllowedRenderDomains)
	if len(p.AllowedRenderDomains) > 0 {
		out[AttrAllowedRenderDomains] = strings.Join(p.AllowedRenderDomains, ",")
	}
	delete(out, AttrReportFloor)
	if floor, ok := reportFloor(p); ok {
		out[AttrReportFloor] = strconv.FormatFloat(floor, 'f', -1, 64)
	}
	return out
}

// DefaultReportFloor is the score below which detectors report nothing
// unless asked to (ml-detectors, CIGUA_REPORT_FLOOR): a rule with a lower
// threshold never fires without report_floor.
const DefaultReportFloor = 0.5

// reportFloor is the lowest score p needs its detectors to report:
// the session floor, when sessions are on, and the threshold of each
// enabled rule below DefaultReportFloor. A threshold that is not a number in
// [0, 1] is left out; with none of them below the default floor nothing is
// sent, so a profile of ordinary thresholds costs nothing.
func reportFloor(p domain.Profile) (float64, bool) {
	floor, ok := 0.0, false
	lower := func(v float64) {
		if v >= 0 && v <= 1 && (!ok || v < floor) {
			floor, ok = v, true
		}
	}
	if p.Session.Enabled {
		lower(p.Session.WithDefaults().Floor)
	}
	for _, r := range p.Detections {
		if r.Enabled && r.Threshold < DefaultReportFloor {
			lower(r.Threshold)
		}
	}
	return floor, ok
}

// firedSpans returns the non-empty spans of the fired detections, clipped
// to the body, and whether every fired detection has one (can be masked).
// Spans are UTF-8 byte offsets into the body, [start, end).
func firedSpans(body []byte, dets []domain.Detection, fired map[string]bool) ([]domain.Span, bool) {
	var spans []domain.Span
	all := true
	for _, d := range dets {
		if !fired[string(d.ID)] {
			continue
		}
		has := false
		for _, s := range d.Spans {
			s.Start, s.End = max(0, s.Start), min(len(body), s.End)
			if s.Start < s.End {
				spans = append(spans, s)
				has = true
			}
		}
		all = all && has
	}
	return spans, all
}

// maskSpans replaces the spans with "[REDACTED]". It returns nil when there
// is no span (nothing can be masked).
func maskSpans(body []byte, spans []domain.Span) []byte {
	if len(spans) == 0 {
		return nil
	}
	mask := make([]bool, len(body))
	for _, s := range spans {
		for i := s.Start; i < s.End; i++ {
			mask[i] = true
		}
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
