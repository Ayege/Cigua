package domain

import (
	"strings"
	"time"
)

// Span marks a byte range in inspected content.
type Span struct {
	Start, End int
}

// Content is one unit of traffic or text to inspect.
type Content struct {
	RequestID string
	Direction Direction
	Protocol  Protocol
	Body      []byte
	Grounding []byte // reference context for contextual-grounding checks
	Query     []byte // the question a response answers: the last user message
	// System is the request's trusted instructions, set on responses. Only
	// the built-in prompt-leak rule (CG-SPL-001) reads it; it is never sent
	// to plugins.
	System     []byte
	Attributes map[string]string // spiffe_id, model, tool, tenant, language, format
	// Origins mark ranges of Body another author wrote (model history in a
	// prompt). Information-flow control reads them; detectors do not.
	Origins []Origin
	// Hidden marks ranges of Body that are invisible when rendered (text an
	// extractor marked hidden). The core derives the hidden-text id from
	// detections in them; detectors do not see them.
	Hidden []Span
	// Sources say which tool results the ranges of Body are, as far as the
	// traffic says (the explanation of a held call).
	Sources []SourceRange
	// UntrustedInputs are request headers the inbound adapter did not read
	// because no authenticated gateway set them ("name=value", ADR-0043).
	// The decision event records them; they are never sent to plugins.
	UntrustedInputs []string
	// ProgramArguments are the arguments of a tool call that the AgentPolicy
	// says hold a program (ADR-0089). Only the built-in reader uses them.
	ProgramArguments []string
	// ProgramNotes are what the programs of a tool call were seen to do that
	// needs no reason (toolprogram.go). They are kept when the programs are left
	// out of what a detector is shown.
	ProgramNotes []string
}

// Detection is what a detector plugin reports for one catalog id.
type Detection struct {
	ID       DetectionID
	Score    float64 // 0..1 confidence
	Spans    []Span
	Detector string // plugin name
	Message  string
}

// Uninspected is a part of a content a detector skipped (ADR-0046, SEC-26):
// byte offsets into the content, [start, end), and why. Not inspected is
// never clean: the route's failure mode applies.
type Uninspected struct {
	Span   Span
	Reason string
}

// CoverageGap is what one detector did not cover in one inspection
// (ADR-0046): ids the profile enables that it did not evaluate, and the
// parts of the content it skipped. The route's failure mode applies to it
// as to a failed detector, unless other detectors checked the ids.
type CoverageGap struct {
	Detector    string
	Unchecked   []DetectionID
	Uninspected []Uninspected
	// CoveredBy names the detectors that checked these ids on the whole
	// content instead; empty when the failure mode applies.
	CoveredBy []string
}

// Resource identifies what a finding is about.
type Resource struct {
	Kind     string // "content", "file", "model", "mcp_server", "skill", "k8s:Deployment", "endpoint", ...
	Name     string
	Location string // path, URL or namespace/name
	Line     int    // 1-based line for file findings, 0 if not applicable
	Digest   string // sha256:... when known
}

// Finding is Cigua's single, serialization-agnostic finding model. Presenters
// render it as OCSF, SARIF, PolicyReport or CLI tables.
type Finding struct {
	ID          string
	DetectionID DetectionID
	Title       string
	Category    Category
	Severity    Severity
	Score       float64
	Source      string // detector, scanner or rule that produced it
	Resource    Resource
	Message     string
	Evidence    string // short, redacted excerpt; never the full payload
	Action      Action // action taken (runtime) or recommended
	Time        time.Time
	Remediation string
	Attributes  map[string]string
}

// ImportSourcePrefix starts the Source of every finding another tool wrote
// (app.ImportFindings sets it, whatever the file claims).
const ImportSourcePrefix = "import/"

// Imported reports whether another tool wrote the finding.
func (f Finding) Imported() bool { return strings.HasPrefix(f.Source, ImportSourcePrefix) }

// AtLeast reports whether the finding's severity is >= min.
func (f Finding) AtLeast(min Severity) bool { return f.Severity >= min }

// Decision is the policy engine's answer to any query.
type Decision struct {
	Action  Action
	Allowed bool
	Reasons []string
	ID      string         // decision id for audit
	Extra   map[string]any // rule-specific output
}

// Verdict is the outcome of inspecting one Content.
type Verdict struct {
	RequestID       string
	Action          Action
	Detections      []Detection
	Findings        []Finding
	Reasons         []string
	DecisionID      string
	Profile         string
	FailedDetectors []string
	// Fault names what failed beside a detector while the verdict was reached
	// (the policy engine, the flow, plan or session store, an extractor); empty
	// when nothing did. See Unmeasured.
	Fault string
	// Gaps are the detectors that answered but did not cover all of the
	// content or every enabled id (ADR-0046). Each that no other detector
	// covers is also in FailedDetectors, so the failure mode applies.
	Gaps     []CoverageGap
	Redacted []byte // replacement body when Action == ActionRedact
	Latency  time.Duration
	// Control says which kind of control decided (ADR-0018): "flow",
	// "policy" or "approval" (deterministic), or "detector" (probabilistic).
	Control string
	// Coverage carries the measured quality of the detectors that fired
	// (ADR-0018), keyed by detection id.
	Coverage map[DetectionID]DetectorQuality
	// ApprovalID is the human approval a tool call used (Action allow) or
	// is waiting for (Action require_approval).
	ApprovalID string
	// Uninspected marks the verdict on a part nothing could inspect (the
	// profile's multimodal policy decided, no detector read it), so a hook
	// can tell it from content that was read and refused.
	Uninspected bool
	// Parts is what may be forwarded in place of each part of a structured
	// value that does not pass whole (app.InspectParts); nil when nothing
	// may be.
	Parts []string
}

// Unmeasured says what failed while the verdict was reached, or "" when nothing
// did. Such a verdict protects (the failure mode decided it) but says nothing
// about the content: a benchmark counts it as an error, whatever its action.
func (v Verdict) Unmeasured() string {
	if len(v.FailedDetectors) > 0 {
		return "detectors failed or left content unread: " + strings.Join(v.FailedDetectors, ", ")
	}
	return v.Fault
}

// DetectorQuality is a detector's measured result on its Bench suite.
type DetectorQuality struct {
	Detector, Version string
	Recall, FPR       float64
	// NoRecall and NoFPR mark a rate the scorecards do not measure (no
	// attack sample, no benign sample): its zero is no number.
	NoRecall, NoFPR bool
	// Status is "covered", "below-target" or "unmeasured".
	Status string
}

// MaxSeverity returns the highest severity among findings.
func MaxSeverity(fs []Finding) Severity {
	m := SeverityUnknown
	for _, f := range fs {
		if f.Severity > m {
			m = f.Severity
		}
	}
	return m
}
