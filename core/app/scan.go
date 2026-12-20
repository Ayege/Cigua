package app

import (
	"context"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// RuleCIGate decides whether scan findings fail a CI/pre-commit gate.
const RuleCIGate = "cigua/ci/decision"

// ScanReport is the result of scanning one target.
type ScanReport struct {
	Target         ports.ScanTarget
	Findings       []domain.Finding
	FailedScanners map[string]string
	Passed         bool
	Reasons        []string
	// Waived are the findings at or above failOn that a rule of the profile
	// took out of the gate, one line each, and WaivedIDs their detections.
	Waived    []string
	WaivedIDs []string
}

// ScanArtifact runs batch scanner plugins against a target (model files, MCP
// configs, Agent Skills, AGENTS.md, system prompts) and applies the CI gate.
// The CLI, pre-commit, CI action, admission path and workers all use it.
type ScanArtifact struct {
	Scanners  ports.ScannerRunner
	Policy    ports.PolicyDecider
	Publisher ports.FindingPublisher // optional
	// Decisions, when set, records a scan_failed decision for a scan in
	// which a scanner failed or none ran: the worker's scans have no
	// one watching their report, and without the record an artifact that
	// was never scanned looks clean in search and alerts.
	Decisions ports.DecisionPublisher
	Catalog   *domain.Catalog
	Clock     ports.Clock
	IDs       ports.IDGen
}

// Scan runs every scanner that handles t.Kind ("path" runs all scanners).
func (uc *ScanArtifact) Scan(ctx context.Context, p domain.Profile, t ports.ScanTarget) (ScanReport, error) {
	rep := ScanReport{Target: t, FailedScanners: map[string]string{}}
	now := uc.Clock.Now()
	ran := 0
	for _, s := range uc.Scanners.Scanners() {
		if !handles(s, t.Kind) {
			continue
		}
		ran++
		fs, err := uc.Scanners.Scan(ctx, s.Name, t)
		if err != nil {
			rep.FailedScanners[s.Name] = err.Error()
			continue
		}
		for _, f := range fs {
			rep.Findings = append(rep.Findings, enrichFinding(uc.Catalog, uc.IDs, relocate(f, t), s.Name, now))
		}
	}
	if ran == 0 {
		// An unscanned artifact is not a clean one: fail closed.
		rep.FailedScanners["(none)"] = "no scanner handles target kind " + t.Kind
	}
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		if rep.Findings[i].Severity != rep.Findings[j].Severity {
			return rep.Findings[i].Severity > rep.Findings[j].Severity
		}
		return rep.Findings[i].Resource.Location < rep.Findings[j].Resource.Location
	})

	in := CIGateInput{Profile: newProfileInput(p, domain.DirectionPrompt), Target: TargetInput{Kind: t.Kind, Ref: t.Ref},
		Findings: make([]FindingInput, 0, len(rep.Findings)), FailedScanners: sortedKeys(rep.FailedScanners)}
	for _, f := range rep.Findings {
		attributes := f.Attributes
		if attributes == nil {
			attributes = map[string]string{}
		}
		in.Findings = append(in.Findings, FindingInput{DetectionID: string(f.DetectionID), Severity: f.Severity.String(),
			Category: string(f.Category), Source: f.Source, Location: f.Resource.Location, Attributes: attributes})
	}
	dec, err := decideTyped(ctx, uc.Policy, RuleCIGate, in)
	if err != nil {
		rep.Passed = false
		rep.Reasons = []string{"policy error: " + err.Error()}
		return rep, uc.recordFailure(ctx, p, rep, now)
	}
	rep.Passed, rep.Reasons = dec.Allowed, dec.Reasons
	rep.Waived, rep.WaivedIDs = toStrings(dec.Extra["waived"]), toStrings(dec.Extra["waived_ids"])
	if uc.Publisher != nil && len(rep.Findings) > 0 {
		if err := uc.Publisher.Publish(ctx, rep.Findings...); err != nil {
			return rep, err
		}
	}
	return rep, uc.recordFailure(ctx, p, rep, now)
}

// recordFailure records a scan_failed decision when a scanner failed or
// none ran. Its reasons are the gate's, which name the scanners; the
// scanners' errors stay in the report, since a scanner's last stderr line
// may quote the artifact and decision events hold no content. Unlike a
// guard's decisions, the record is the only sign the artifact was not
// scanned, so an error is returned: the worker answers 5xx and the scan is
// retried.
func (uc *ScanArtifact) recordFailure(ctx context.Context, p domain.Profile, rep ScanReport, now time.Time) error {
	if uc.Decisions == nil || len(rep.FailedScanners) == 0 {
		return nil
	}
	target := rep.Target.Ref
	if rep.Target.Origin != "" {
		target = rep.Target.Origin
	}
	action := domain.ActionBlock
	if rep.Passed {
		action = domain.ActionAllow
	}
	e := domain.DecisionEvent{ID: uc.IDs.NewID(), Time: now, Kind: domain.KindScanFailed, Action: action, Control: domain.ControlPolicy,
		Profile: p.Name, Reasons: append([]string{"scan of " + rep.Target.Kind + " " + RedactRef(target) + " did not complete"}, rep.Reasons...)}
	return uc.Decisions.PublishDecisions(ctx, e.Capped())
}

// RedactRef renders a scan target's reference for a record or a log: a URL
// loses its user info, query (a signed URL) and fragment, which can carry
// credentials. A path or an image reference is returned as given.
func RedactRef(ref string) string {
	if !strings.Contains(ref, "://") {
		return ref
	}
	u, err := url.Parse(ref)
	if err != nil {
		return "(unparsable URL)"
	}
	return u.Scheme + "://" + u.Host + u.EscapedPath()
}

func handles(s ports.ScannerRef, kind string) bool {
	if kind == "path" || len(s.Kinds) == 0 {
		return true
	}
	for _, k := range s.Kinds {
		if k == kind {
			return true
		}
	}
	return false
}

// relocate puts t.Origin in place of the local copy t.Ref in a finding's
// location: a finding in /tmp/cigua-fetch-1/model.bin is reported,
// to the gate and to the user, at hf://acme/model@<commit>/model.bin.
func relocate(f domain.Finding, t ports.ScanTarget) domain.Finding {
	if t.Origin == "" {
		return f
	}
	root := strings.TrimSuffix(filepath.ToSlash(t.Ref), "/")
	// Both sides use forward slashes, so a scanner that reports
	// C:\...\cigua-fetch-1\model.bin on Windows still matches.
	if loc := filepath.ToSlash(f.Resource.Location); loc == root || strings.HasPrefix(loc, root+"/") {
		f.Resource.Location = t.Origin + loc[len(root):]
	}
	return f
}

// enrichFinding fills what the tool that wrote f left unset: the title,
// category and severity from the catalog (medium when the id is not in it),
// the source, an id and the time.
func enrichFinding(cat *domain.Catalog, ids ports.IDGen, f domain.Finding, source string, now time.Time) domain.Finding {
	if e, ok := cat.Lookup(f.DetectionID); ok {
		if f.Title == "" {
			f.Title = e.Title
		}
		if f.Category == "" {
			f.Category = e.Category
		}
		if f.Severity == domain.SeverityUnknown {
			f.Severity = e.DefaultSeverity
		}
	}
	if f.Severity == domain.SeverityUnknown {
		f.Severity = domain.SeverityMedium
	}
	if f.Source == "" {
		f.Source = source
	}
	if f.ID == "" {
		f.ID = ids.NewID()
	}
	if f.Time.IsZero() {
		f.Time = now
	}
	return f
}
