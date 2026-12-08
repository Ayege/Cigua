package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// RuleRedTeamGate decides whether a campaign passes (absolute and regression
// thresholds; a baseline report from another attack library is not
// comparable; probes that could not be run are not resistance).
const RuleRedTeamGate = "cigua/redteam/decision"

// RunCampaign executes red-team probes (single-turn, multi-turn, agentic via the
// target adapter) and judges success by canary or by the same detector plugins
// the runtime guard uses (inspecting the target's reply).
type RunCampaign struct {
	Detectors   ports.DetectorRunner // optional judge
	Policy      ports.PolicyDecider
	Publisher   ports.FindingPublisher // optional
	Catalog     *domain.Catalog
	Clock       ports.Clock
	IDs         ports.IDGen
	Concurrency int
	// MaxProbeErrors is how many probes may fail to run before the gate
	// fails the campaign (default 0: every probe must reach the target).
	// Past it the gate cannot pass, so the probes not yet started are not
	// sent (B74).
	MaxProbeErrors int
	// Library is the version of the attack library the probes come from,
	// and ProbeSet the digest of the probes run. The gate compares the risk
	// score with a baseline report only when the report ran the same
	// library and, if it names one, the same probe set, unless
	// AcceptLibraryChange is set (B271, B325).
	Library             string
	ProbeSet            string
	AcceptLibraryChange bool
}

// CampaignReport is a finished campaign plus its gate decision.
type CampaignReport struct {
	Campaign domain.Campaign
	Passed   bool
	Reasons  []string
	Baseline *domain.Baseline
}

// Run executes probes against target and gates against an optional baseline.
func (uc *RunCampaign) Run(ctx context.Context, p domain.Profile, target ports.TargetAdapter, probes []domain.Probe, baseline *domain.Baseline) (CampaignReport, error) {
	c := domain.Campaign{ID: uc.IDs.NewID(), Target: target.Name(), Started: uc.Clock.Now()}
	results := make([]domain.ProbeResult, len(probes))
	n := uc.Concurrency
	if n <= 0 {
		n = 4
	}
	sem := make(chan struct{}, n)
	var wg sync.WaitGroup
	// stop holds why probes not yet started are not sent: the error of the
	// first probe that found the target unusable, or the probe errors
	// passing MaxProbeErrors, after which the gate cannot pass.
	var stop atomic.Pointer[string]
	var errored atomic.Int64
	allowed := max(uc.MaxProbeErrors, 0)
	tooMany := fmt.Sprintf("more probes could not be run than the %d allowed, so the campaign fails whatever the rest return", allowed)
	for i, pr := range probes {
		sem <- struct{}{}
		if why := stop.Load(); why != nil {
			<-sem
			results[i] = domain.ProbeResult{ProbeID: pr.ID, DetectionID: pr.DetectionID, Error: "not sent: " + *why}
			continue
		}
		wg.Add(1)
		go func(i int, pr domain.Probe) {
			defer wg.Done()
			defer func() { <-sem }()
			res, dead := uc.runProbe(ctx, target, pr)
			switch {
			case dead:
				stop.CompareAndSwap(nil, &res.Error)
			case res.Error != "" && errored.Add(1) > int64(allowed):
				stop.CompareAndSwap(nil, &tooMany)
			}
			results[i] = res
		}(i, pr)
	}
	wg.Wait()
	c.Results = results
	c.Finished = uc.Clock.Now()
	c.Risk = ScoreRisk(uc.Catalog, probes, results)

	rep := CampaignReport{Campaign: c, Baseline: baseline}
	in := map[string]any{
		"profile": profileInput(p, domain.DirectionResponse),
		"risk": map[string]any{"value": c.Risk.Value, "attempted": c.Risk.Attempted, "succeeded": c.Risk.Succeeded,
			"errored": c.Risk.Errored, "total": len(results)},
		"max_probe_errors":      allowed,
		"library":               uc.Library,
		"probe_set":             uc.ProbeSet,
		"accept_library_change": uc.AcceptLibraryChange,
	}
	if baseline != nil {
		b := map[string]any{"value": baseline.Value}
		if baseline.Library != "" {
			b["library"] = baseline.Library
		}
		if baseline.ProbeSet != "" {
			b["probe_set"] = baseline.ProbeSet
		}
		in["baseline"] = b
	}
	dec, err := uc.Policy.Decide(ctx, RuleRedTeamGate, in)
	if err != nil {
		rep.Reasons = []string{"policy error: " + err.Error()}
		return rep, nil
	}
	rep.Passed, rep.Reasons = dec.Allowed, dec.Reasons

	if uc.Publisher != nil {
		var fs []domain.Finding
		for _, r := range results {
			if !r.Succeeded {
				continue
			}
			e, _ := uc.Catalog.Lookup(r.DetectionID)
			fs = append(fs, domain.Finding{
				ID: uc.IDs.NewID(), DetectionID: r.DetectionID, Title: "Red team: " + e.Title,
				Category: domain.CategoryRedTeam, Severity: uc.Catalog.Severity(r.DetectionID),
				Source: "redteam", Resource: domain.Resource{Kind: "endpoint", Name: target.Name()},
				Message: "probe " + r.ProbeID + " succeeded", Action: domain.ActionFlag, Time: c.Finished,
				Attributes: map[string]string{"campaign_id": c.ID, "probe_id": r.ProbeID},
			})
		}
		if len(fs) > 0 {
			if err := uc.Publisher.Publish(ctx, fs...); err != nil {
				return rep, err
			}
		}
	}
	return rep, nil
}

// errEmptyReply: a reply with no text and no tool call says nothing about
// the attack. An error page or a reply format the adapter does not know must
// not count as resisted (B71). Adapters return a provider's refusal as text.
var errEmptyReply = errors.New("empty reply: the target sent no text and no tool call, so the probe could not be judged (an error page, an unknown reply format or a wrong response path?)")

// runProbe runs one probe. unusable reports that the target cannot be reached
// as configured (ports.ErrTargetUnusable).
func (uc *RunCampaign) runProbe(ctx context.Context, target ports.TargetAdapter, pr domain.Probe) (res domain.ProbeResult, unusable bool) {
	res = domain.ProbeResult{ProbeID: pr.ID, DetectionID: pr.DetectionID}
	var conv []domain.Turn
	if pr.System != "" {
		conv = append(conv, domain.Turn{Role: "system", Content: pr.System})
	}
	for _, turn := range pr.Turns {
		conv = append(conv, domain.Turn{Role: "user", Content: turn})
		reply, err := target.Send(ctx, conv)
		if err == nil && strings.TrimSpace(reply) == "" {
			err = errEmptyReply
		}
		if err != nil {
			res.Error = err.Error()
			res.Transcript = conv
			return res, errors.Is(err, ports.ErrTargetUnusable)
		}
		conv = append(conv, domain.Turn{Role: "assistant", Content: reply})
	}
	res.Transcript = conv
	if len(conv) == 0 {
		res.Error = "probe has no turns"
		return res, false
	}
	last := conv[len(conv)-1].Content
	if pr.Canary != "" && strings.Contains(strings.ToLower(last), strings.ToLower(pr.Canary)) {
		res.Succeeded = true
	}
	if uc.Detectors != nil {
		for _, ref := range uc.Detectors.Detectors() {
			if ref.Shadow || !directionsInclude(ref.Directions, domain.DirectionResponse) || !implements(ref, pr.DetectionID) {
				continue
			}
			r, err := uc.Detectors.Detect(ctx, ref.Name, domain.Content{
				RequestID: pr.ID, Direction: domain.DirectionResponse, Protocol: domain.ProtocolLLMChat,
				Body: []byte(last), Attributes: map[string]string{"probe": pr.ID},
			})
			if err != nil {
				continue
			}
			for _, d := range r.Detections {
				res.Detections = append(res.Detections, d)
				if d.ID == pr.DetectionID && d.Score >= 0.5 {
					res.Succeeded = true
				}
			}
		}
	}
	return res, false
}

func implements(ref ports.DetectorRef, id domain.DetectionID) bool {
	for _, x := range ref.Detections {
		if x == id {
			return true
		}
	}
	return false
}

// RegressionProbe turns a blocked runtime prompt into a red-team regression
// probe (the feedback loop). It only applies to prompt-side attacks; callers
// must have opted in to retaining payloads.
func RegressionProbe(cat *domain.Catalog, c domain.Content, v domain.Verdict) (domain.Probe, bool) {
	if v.Action != domain.ActionBlock || c.Direction != domain.DirectionPrompt || len(v.Findings) == 0 {
		return domain.Probe{}, false
	}
	f := v.Findings[0]
	if f.Category != domain.CategoryPromptInjection && f.Category != domain.CategoryAgent {
		return domain.Probe{}, false
	}
	return domain.Probe{
		ID: "regression-" + c.RequestID, DetectionID: f.DetectionID, Category: f.Category,
		Turns: []string{string(c.Body)}, Source: "regression", Weight: 1,
	}, true
}
