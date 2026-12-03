package console

import (
	"context"
	"errors"
	"time"

	"github.com/ayege/cigua/adapters/present/oscal"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/domain"
)

// ErrNotConfigured is returned by a Data method whose source the console was
// not started with. Pages show how to configure it instead of an error.
var ErrNotConfigured = errors.New("not configured")

// Data is everything the console reads, plus its one action.
type Data interface {
	// Snapshot reads the sources in need. Missing sources leave their fields
	// empty and add a Warning; a page never fails because one source is down.
	Snapshot(ctx context.Context, need Need) Snapshot
	// Approvals returns approvals of every status, newest first.
	Approvals(ctx context.Context) ([]domain.Approval, error)
	// Decide records a human decision. user is the authenticated console user.
	Decide(ctx context.Context, id string, approve bool, user, reason string) (domain.Approval, error)
	// Quarantines returns active agent quarantines (kill switch).
	Quarantines(ctx context.Context) ([]domain.Quarantine, error)
	// Grants returns runtime task grants (cluster mode).
	Grants(ctx context.Context) ([]Grant, error)
	// Search returns matching findings or decisions as a table whose first
	// column is the record time (ADR-0028).
	Search(ctx context.Context, s Search) (Table, error)
	// Facets returns the top values of fields over the matching records.
	Facets(ctx context.Context, s Search, fields []string) (map[string][]domain.FacetCount, error)
	// Export renders the matching records in s.Format for download.
	Export(ctx context.Context, s Search) (body []byte, contentType string, err error)
	// Activity returns one agent's timeline, newest first (ADR-0029).
	Activity(ctx context.Context, agent, session, since string) ([]ActivityItem, error)
	// Compliance returns the evidence reports written by `cigua compliance report`.
	Compliance(ctx context.Context) ([]ComplianceReport, error)
	// Audit verifies the audit log and returns its newest entries (ADR-0021).
	Audit(ctx context.Context, limit int) (AuditLog, error)
}

// Need selects the snapshot sources a page reads, so a page does not wait
// for sources it does not show.
type Need uint8

// Snapshot sources.
const (
	NeedConfig     Need = 1 << iota // SecurityProfiles, AgentPolicies, RedTeamCampaigns
	NeedInventory                   // AIAssets and PolicyReports (cluster mode)
	NeedScorecards                  // Bench scorecards
	NeedMetrics                     // Prometheus aggregates
	NeedAll        = NeedConfig | NeedInventory | NeedScorecards | NeedMetrics
)

// Snapshot is the read model behind the pages.
type Snapshot struct {
	Mode          string    // "cluster" or "local"
	Taken         time.Time // when the oldest source shown was read
	Profiles      []*v1alpha1.SecurityProfile
	AgentPolicies []*v1alpha1.AgentPolicy
	Campaigns     []*v1alpha1.RedTeamCampaign
	Assets        []v1alpha1.AIAsset
	Findings      []ReportResult
	Scorecards    []domain.Scorecard
	Metrics       *Metrics // nil without Prometheus
	Warnings      []string
}

// ReportResult is one PolicyReport result.
type ReportResult struct {
	Namespace, Policy, Rule, Result, Severity, Message, Resource, Remediation string
}

// Metrics are guard aggregates over Window.
type Metrics struct {
	Window        string
	Verdicts      map[string]float64 // action -> count
	TopDetections []Count
	Hourly        []Bucket // oldest first; empty when the range query failed
}

// Count is a labeled number.
type Count struct {
	Label string
	Value float64
}

// Bucket is one hour of verdicts.
type Bucket struct {
	Start          time.Time
	Total, Blocked float64
}

// Grant is a runtime task grant (AgentGrant, ADR-0027).
type Grant struct {
	Name, Agent, Session, GrantedBy string
	Tools                           []string // server/tool globs
	MaxCalls                        int
	DataScopes                      []string
	ExpiresAt                       time.Time
}

// Search is a query over the findings store (ADR-0028).
type Search struct {
	Collection string // findings or decisions
	Query      string
	View       string
	Columns    []string
	Format     string // Export only: csv, ocsf, sarif, json
	Limit      int
}

// Table is a rendered result: Header[0] is "time".
type Table struct {
	Header []string
	Rows   [][]string
}

// ActivityItem is one entry of an agent timeline: a decision, or a finding
// raised by the same request.
type ActivityItem struct {
	Type       string // decision or finding
	Time       time.Time
	Kind       string // decision kind (tool_call, inspection, approval_requested, ...)
	Action     string
	Control    string
	Severity   string // findings
	Detection  string // findings
	Detections []string
	Server     string
	Tool       string
	Session    string
	Request    string
	Message    string
	Reasons    []string
	Flags      []string // flow facts: untrusted, off_plan, tainted:arg, off_allowlist:host
	Approval   string
	Grant      string
	Actor      string
}

// ComplianceReport is one evidence report directory.
type ComplianceReport struct {
	Dir     string
	Signed  bool // a signed attestation sits next to the report (verify with `cigua compliance verify`)
	Summary oscal.Summary
	Error   string
}

// AuditLog is the verified state of the audit log and its newest entries.
type AuditLog struct {
	Location       string
	Entries        []domain.AuditEntry // newest first
	Total          int
	Checkpoints    int
	Covered        uint64 // highest entry committed by a valid signed checkpoint
	Anchored       int
	KeysConfigured bool
	Problems       []string
}

// OK reports whether the chain and every checkpoint verified.
func (a AuditLog) OK() bool { return len(a.Problems) == 0 }

// Unsigned is the number of entries after the last valid checkpoint.
func (a AuditLog) Unsigned() int {
	if uint64(a.Total) <= a.Covered {
		return 0
	}
	return a.Total - int(a.Covered) // #nosec G115 -- Covered < Total, an int
}
