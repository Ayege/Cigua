package app

import (
	"cmp"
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
	// Judged has one entry per skill that the LLM pass looked at, whether
	// it rated the skill or not; empty when the pass is off (SkillJudging).
	Judged []domain.SkillJudgment
	// Notes are what the reader should know of the scan besides its findings:
	// which feed of known malicious skills the skills were compared with, or
	// that there was none.
	Notes []string
	// Marks has one entry per finding, in the order of Findings.
	Marks []Mark
	// Expired are the exceptions whose day is past, and Unused those that
	// still apply but match no finding of this target, one line each.
	Expired, Unused []string
}

// Mark is what the gate knows about one finding besides its text: how it is
// named, and what let it through ahead of the scan.
type Mark struct {
	Fingerprint, Path string
	// Known and Note are those of FindingInput.
	Known, Note string
	// Exception is set when an exception that still applies covers the
	// finding.
	Exception *Exception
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
	// Unread and Formats, when both are set, add to a scan of files a finding
	// (DetectionUnreadFile) for each file of a known model format that no
	// scanner reads. Without them the scan does not say what it did not read:
	// a worker scans files it does not hold.
	Unread  ports.UnreadFiles
	Formats []domain.ModelFormat
	// Indicators, when set, compares the skills of a scan of files with the
	// cached feed of known malicious skills, after the scanners and before the
	// judge, which does not rate a skill that is a known copy (ADR-0086).
	Indicators *SkillIndicators
	// Judging, when set, adds the LLM pass to a scan of files, after the
	// scanners: a finding for each skill that the judge rates malicious or
	// suspicious, and one for each skill it could not rate in full. Its
	// listing of the files is taken before the scanners run, so that a file
	// that changes during the scan is not sent as it has become. It never
	// removes or lowers a finding of a scanner. Off unless the operator
	// turns it on, since it sends the skill to a third party (ADR-0077).
	Judging *SkillJudging
	// Known and Exceptions are what the gate was told to let through ahead
	// of the scan, and Since the revision Known stands for. Admission and the
	// worker leave them empty, and the gate then decides on the findings
	// and the profile alone.
	Known      Known
	Exceptions []Exception
	Since      string
}

// Scan runs every scanner that handles t.Kind ("path" runs all scanners).
func (uc *ScanArtifact) Scan(ctx context.Context, p domain.Profile, t ports.ScanTarget) (ScanReport, error) {
	rep := ScanReport{Target: t, FailedScanners: map[string]string{}}
	now := uc.Clock.Now()
	ran := 0
	// files[i] is where Findings[i]'s file is on this machine, which relocate
	// is about to hide behind the origin.
	var files []string
	var claims []domain.ReadClaim
	var failed failedReads
	isPath := t.Kind == "path"
	// The judge's listing is taken before any scanner reads a file, so that
	// what the judge is sent is what the scanners were given to read.
	var listing JudgeListing
	if uc.Judging != nil && isPath {
		listing = uc.Judging.List(ctx, t)
	}
	for _, s := range uc.Scanners.Scanners() {
		if !handles(s, t.Kind) {
			continue
		}
		ran++
		fs, err := uc.Scanners.Scan(ctx, s.Name, t)
		if err != nil {
			rep.FailedScanners[s.Name] = err.Error()
			failed.add(s.Name, s.Reads)
			continue
		}
		claims = append(claims, s.Reads...)
		for _, f := range fs {
			files = append(files, f.Resource.Location)
			rep.Findings = append(rep.Findings, enrichFinding(uc.Catalog, uc.IDs, relocate(f, t), s.Name, now))
		}
	}
	if ran == 0 {
		// An unscanned artifact is not a clean one: fail closed.
		rep.FailedScanners["(none)"] = "no scanner handles target kind " + t.Kind
	}
	if uc.Unread != nil && len(uc.Formats) > 0 && isPath {
		fs, err := uc.unreadFindings(ctx, t, claims, failed)
		if err != nil {
			rep.FailedScanners[UnreadCheck] = err.Error()
		}
		for _, f := range fs {
			files = append(files, f.Resource.Location)
			rep.Findings = append(rep.Findings, enrichFinding(uc.Catalog, uc.IDs, relocate(f, t), UnreadSource, now))
		}
	}
	if uc.Indicators != nil && isPath {
		run, err := uc.Indicators.Run(ctx, t, now)
		if err != nil {
			rep.FailedScanners[IndicatorCheck] = err.Error()
		}
		if run.Note != "" {
			rep.Notes = append(rep.Notes, run.Note)
		}
		for _, f := range run.Findings {
			files = append(files, f.Resource.Location)
			rep.Findings = append(rep.Findings, enrichFinding(uc.Catalog, uc.IDs, relocate(f, t), IndicatorSource, now))
		}
	}
	if uc.Judging != nil && isPath {
		judging := *uc.Judging
		if judging.Catalog == nil {
			judging.Catalog = uc.Catalog
		}
		run := judging.RunListed(ctx, t, listing, rep.Findings, files)
		rep.Judged = run.Judgments
		for _, f := range run.Findings {
			files = append(files, f.Resource.Location)
			rep.Findings = append(rep.Findings, enrichFinding(uc.Catalog, uc.IDs, relocate(f, t), JudgeSource, now))
		}
	}
	order := make([]int, len(rep.Findings))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(i, j int) bool {
		a, b := rep.Findings[order[i]], rep.Findings[order[j]]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		return a.Resource.Location < b.Resource.Location
	})
	files, rep.Findings = reorder(files, order), reorder(rep.Findings, order)

	today := now.UTC().Format(DateLayout)
	in := CIGateInput{Profile: newProfileInput(p, domain.DirectionPrompt), Target: TargetInput{Kind: t.Kind, Ref: t.Ref},
		Findings: make([]FindingInput, 0, len(rep.Findings)), FailedScanners: sortedKeys(rep.FailedScanners),
		Date: today, Since: uc.Since, Exceptions: append([]Exception{}, uc.Exceptions...)}
	root := cmp.Or(t.Origin, t.Root, t.Ref)
	for i, f := range rep.Findings {
		attributes := f.Attributes
		if attributes == nil {
			attributes = map[string]string{}
		}
		m := Mark{Path: domain.RepoPath(t.Cwd, t.PathPrefix, root, f.Resource.Location)}
		m.Fingerprint = domain.Fingerprint(f.DetectionID, m.Path, f.Source, f.Message)
		if uc.Known != nil {
			m.Known, m.Note = uc.Known.Take(m.Fingerprint, files[i])
		}
		rep.Marks = append(rep.Marks, m)
		in.Findings = append(in.Findings, FindingInput{DetectionID: string(f.DetectionID), Severity: f.Severity.String(),
			Category: string(f.Category), Source: f.Source, Location: f.Resource.Location, Attributes: attributes,
			Fingerprint: m.Fingerprint, Path: m.Path, Known: m.Known, Note: m.Note})
	}
	dec, err := decideTyped(ctx, uc.Policy, RuleCIGate, in)
	if err != nil {
		rep.Passed = false
		rep.Reasons = []string{"policy error: " + err.Error()}
		return rep, uc.recordFailure(ctx, p, rep, now)
	}
	rep.Passed, rep.Reasons = dec.Allowed, dec.Reasons
	rep.Waived, rep.WaivedIDs = toStrings(dec.Extra["waived"]), toStrings(dec.Extra["waived_ids"])
	rep.Expired, rep.Unused = toStrings(dec.Extra["expired"]), toStrings(dec.Extra["unused"])
	applyExceptions(rep.Marks, asMaps(dec.Extra["applied"]))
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
	root := strings.TrimSuffix(filepath.ToSlash(cmp.Or(t.Root, t.Ref)), "/")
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

func reorder[T any](xs []T, order []int) []T {
	out := make([]T, len(order))
	for i, o := range order {
		out[i] = xs[o]
	}
	return out
}

// applyExceptions records on each mark the exception that the gate says
// covers its fingerprint (the gate's "applied" output).
func applyExceptions(marks []Mark, applied []map[string]any) {
	by := map[string]*Exception{}
	for _, a := range applied {
		by[str(a, "fingerprint")] = &Exception{ID: str(a, "id"), Path: str(a, "path"), Reason: str(a, "reason"), Owner: str(a, "owner"), Expires: str(a, "expires")}
	}
	for i := range marks {
		marks[i].Exception = by[marks[i].Fingerprint]
	}
}
