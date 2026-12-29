package domain

import "time"

// Governance, risk and compliance (Phase 20, ADR-0021).
//
// Cigua turns findings, scorecards, red-team results and the AI system
// register into evidence. It never certifies anything: a control has
// evidence, a named gap, or is not applicable. There is deliberately no
// status that claims conformity (threat T121).

// Framework is a control framework (EU AI Act, NIST AI RMF, ISO/IEC 42001...).
type Framework struct {
	ID      string
	Title   string
	Version string
	URL     string
}

// EvidenceKind names a kind of evidence a control can require.
type EvidenceKind string

const (
	// EvidenceDetection: configured detectors or scanners cover the ids.
	EvidenceDetection EvidenceKind = "detection"
	// EvidenceScorecard: a Cigua Bench scorecard measures the ids.
	EvidenceScorecard EvidenceKind = "scorecard"
	// EvidenceRedTeam: a red-team campaign report that passed its gate.
	EvidenceRedTeam EvidenceKind = "redteam"
	// EvidenceAIBOM: an AI-BOM (CycloneDX ML-BOM) of the systems in scope.
	EvidenceAIBOM EvidenceKind = "aibom"
	// EvidenceRegister: every registered AI system has an owner, purpose,
	// risk tier, data categories and an approval.
	EvidenceRegister EvidenceKind = "register"
	// EvidencePosture: posture was evaluated and no violation of the ids is open.
	EvidencePosture EvidenceKind = "posture"
	// EvidenceAudit: a verified, signed, append-only audit log.
	EvidenceAudit EvidenceKind = "audit"
	// EvidencePolicy: runtime policy is configured (SecurityProfile, AgentPolicy).
	EvidencePolicy EvidenceKind = "policy"
	// EvidenceSigning: signed models or scan attestations.
	EvidenceSigning EvidenceKind = "signing"
)

// EvidenceKinds lists every kind, for validation of the control catalog.
var EvidenceKinds = []EvidenceKind{EvidenceDetection, EvidenceScorecard, EvidenceRedTeam, EvidenceAIBOM,
	EvidenceRegister, EvidencePosture, EvidenceAudit, EvidencePolicy, EvidenceSigning}

// EvidenceRequirement is one piece of evidence a control asks for. IDs, when
// set, must all be covered (for detection, scorecard, posture and policy).
// A nil IDs on a detection or scorecard requirement means "the control's
// detections"; a non-nil empty IDs means "any passing item of this kind".
type EvidenceRequirement struct {
	Kind EvidenceKind
	IDs  []DetectionID
	// Tag, when set, accepts only evidence carrying it (for example
	// "token-budget" or "approvals" for policy evidence).
	Tag  string
	Note string
}

// Control is one requirement of a framework.
type Control struct {
	ID        string // unique across frameworks, e.g. "eu-ai-act-art-15"
	Framework string
	Ref       string // the framework's own reference, e.g. "Art. 15"
	Title     string
	// Detections are the catalog ids that address the control.
	Detections []DetectionID
	Evidence   []EvidenceRequirement
	// AppliesTo limits the control to AI systems in these risk tiers.
	// Empty: it applies whatever the register says.
	AppliesTo []string
	// ReplacedBy, when set, marks the control deprecated: the id of the
	// control that replaces it. DeprecatedSince is the framework release
	// that made the change.
	ReplacedBy      string
	DeprecatedSince string
}

// Evidence is one collected item. It holds identifiers, counts and digests,
// never the content it describes (SEC-09).
type Evidence struct {
	Kind   EvidenceKind
	Source string // file or resource the evidence came from
	Digest string // sha256:<hex> of the source
	Covers []DetectionID
	Tags   []string
	// Passed is false when the evidence exists but shows a problem (a failed
	// red-team gate, an open posture violation, a broken audit chain).
	Passed bool
	Detail string
	Time   time.Time
}

// ControlStatus is the outcome for one control.
type ControlStatus string

const (
	StatusEvidence      ControlStatus = "evidence"
	StatusGap           ControlStatus = "gap"
	StatusNotApplicable ControlStatus = "not-applicable"
)

// ControlResult is one control with its status, the evidence used and the
// named gaps.
type ControlResult struct {
	Control  Control
	Status   ControlStatus
	Evidence []Evidence
	Gaps     []string
	Reason   string
}

// PredicateCompliance is the in-toto predicate type of a signed evidence
// report (the OSCAL assessment-results file is the subject).
const PredicateCompliance = "https://cigua.dev/attestation/compliance/v1"

// ComplianceDisclaimer is carried by every report (threat T121).
const ComplianceDisclaimer = "This report lists evidence collected by Cigua and the gaps it found. " +
	"It is not a certification, an audit opinion or a statement of conformity with any framework or law. " +
	"A qualified assessor must review the evidence and the scope."

// ComplianceReport maps one framework's controls to evidence.
type ComplianceReport struct {
	Framework  Framework
	Generated  time.Time
	Scope      []string // AI systems in scope (register names)
	Results    []ControlResult
	Evidence   []Evidence // every collected item, referenced by results
	Disclaimer string
}

// Count returns the number of results with status s.
func (r ComplianceReport) Count(s ControlStatus) int {
	n := 0
	for _, x := range r.Results {
		if x.Status == s {
			n++
		}
	}
	return n
}

// RiskTier values follow the EU AI Act categories.
const (
	TierProhibited   = "prohibited"
	TierHigh         = "high"
	TierLimited      = "limited"
	TierMinimal      = "minimal"
	TierGPAI         = "gpai"
	TierGPAISystemic = "gpai-systemic"
)

// RiskTiers lists the valid tiers.
var RiskTiers = []string{TierProhibited, TierHigh, TierLimited, TierMinimal, TierGPAI, TierGPAISystemic}

// RegisterEntry is one AI system in the register (AIAsset.spec.register).
type RegisterEntry struct {
	Asset          string // asset id or name
	Kind           AssetKind
	Owner          string
	Purpose        string
	RiskTier       string
	DataCategories []string
	ApprovedBy     string
	ApprovedAt     string
	Controls       []string // control measures in place (see posture CG-POS-017)
}

// Missing lists the register fields that are not filled in.
func (e RegisterEntry) Missing() []string {
	var m []string
	for _, f := range []struct{ name, v string }{{"owner", e.Owner}, {"purpose", e.Purpose}, {"riskTier", e.RiskTier}, {"approval", e.ApprovedBy}} {
		if f.v == "" {
			m = append(m, f.name)
		}
	}
	if len(e.DataCategories) == 0 {
		m = append(m, "dataCategories")
	}
	return m
}

// SystemCard documents one AI system for reviewers (Phase 20.5).
type SystemCard struct {
	Name       string
	Version    string
	Kind       string
	Register   *RegisterEntry
	Components []CardComponent // from the AI-BOM
	Scorecards []CardScore     // Cigua Bench results for detectors protecting it
	RedTeam    []CardRedTeam
	Posture    []string // open posture findings (ids and titles only)
	Generated  time.Time
	Disclaimer string
}

// CardComponent is one AI-BOM component.
type CardComponent struct {
	Type, Name, Version, Supplier, License string
	Hashes                                 []string
}

// CardScore is one detection result from a scorecard.
type CardScore struct {
	Detector, Version, Suite string
	ID                       DetectionID
	Precision, Recall, FPR   float64
	// NoRecall and NoFPR mark rates the suite does not measure.
	NoRecall, NoFPR bool
	Samples         int
}

// CardRedTeam is one red-team campaign summary.
type CardRedTeam struct {
	Campaign, Target, Suite string
	Risk                    int
	Attempted, Succeeded    int
	// Errored counts the probes that could not be run, which the risk leaves
	// out; Library is the attack library the campaign ran.
	Errored  int
	Library  string
	Passed   bool
	Finished time.Time
}

// AuditRecord is one event in the audit log (who allowed what, when).
type AuditRecord struct {
	Time    time.Time
	Actor   string
	Action  string
	Subject string
	Detail  map[string]string
}

// AuditEntry is a record with its position and chain hashes.
type AuditEntry struct {
	Seq    uint64
	Record AuditRecord
	Prev   string // hex SHA-256 of the previous entry ("" for the first)
	Hash   string // hex SHA-256 over Seq, Prev and the canonical record
}

// AuditCheckpoint commits to the log up to Seq. It is signed so that the
// whole chain cannot be rewritten by whoever can write the log.
type AuditCheckpoint struct {
	Seq  uint64
	Hash string // hash of entry Seq
	Time time.Time
}
