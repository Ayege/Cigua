package console

import (
	"context"
	"errors"
	"time"

	"github.com/ayege/cigua/adapters/present/activity"
	"github.com/ayege/cigua/adapters/present/oscal"
	"github.com/ayege/cigua/api/v1alpha1"
	"github.com/ayege/cigua/core/app"
	"github.com/ayege/cigua/core/domain"
	sdk "github.com/ayege/cigua/sdk/go/scanapi"
)

// ErrNotConfigured is returned by a Data method whose source the console was
// not started with. Pages show how to configure it instead of an error.
var ErrNotConfigured = errors.New("not configured")

// ErrNoAlerting is returned by Alerts and Suppressions when the findings
// store is configured but does not serve alerting (no -alerts rules file,
// or a guard's own store, ADR-0030).
var ErrNoAlerting = errors.New("the findings store does not serve alerting")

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
	// Alerts returns the store's alert rules and when each last fired (ADR-0030).
	Alerts(ctx context.Context) ([]AlertRule, error)
	// Suppressions returns every alert suppression, active or expired.
	Suppressions(ctx context.Context) ([]Suppression, error)
	// Sources describes each data source: whether it is configured and where
	// it reads from (credentials removed).
	Sources() []SourceInfo
	// Trust returns skill and MCP server trust decisions (SkillTrust in
	// cluster mode, the local trust store otherwise).
	Trust(ctx context.Context) ([]domain.TrustDecision, error)
	// Intel returns the cached threat-intel advisories (cigua intel sync).
	Intel(ctx context.Context) (Intel, error)
	// Records returns the stored findings, decisions and approvals of the
	// time range since (1h, 24h, 7d) that the entity graph is built from
	// (ADR-0081). ErrNotConfigured without a findings store.
	Records(ctx context.Context, since string) (Records, error)
}

// Intel is the threat-intel cache.
type Intel struct {
	Location   string
	Updated    time.Time // zero: never synced
	Advisories []domain.Advisory
}

// Probe is one attack of the red-team library, without its prompts.
type Probe struct {
	ID, Detection, Category, Source string
	Suites, Tags                    []string
	Turns                           int
}

// AlertRule is an alert rule over a saved view (ADR-0030).
type AlertRule struct {
	Name, View, Query, Window, Cooldown, Severity string
	Threshold                                     int
	Channels                                      []string
	LastFired                                     time.Time // zero: never fired
}

// Suppression is an alert suppression and whether it applies now.
type Suppression struct {
	domain.Suppression
	Active bool
}

// SourceInfo describes one data source of the console.
type SourceInfo struct {
	Key        string // config, inventory, scorecards, metrics, scanapi, store, compliance, audit
	Configured bool
	Location   string // URL, directory or mode; never a credential
	Detail     string // e.g. "2 trusted keys", "approver key set"
}

// Need selects the snapshot sources a page reads, so a page does not wait
// for sources it does not show.
type Need uint8

// Snapshot sources.
const (
	NeedConfig     Need = 1 << iota // SecurityProfiles, AgentPolicies, RedTeamCampaigns, GatewayPolicies, ScanPolicies, CiguaPlugins and the guard's status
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
	Routes        []*v1alpha1.GatewayPolicy
	ScanPolicies  []*v1alpha1.ScanPolicy
	Plugins       []*v1alpha1.CiguaPlugin
	Assets        []v1alpha1.AIAsset
	Findings      []ReportResult
	Scorecards    []domain.Scorecard
	Metrics       *Metrics // nil without Prometheus
	// Guard is how the guard behind --scan-api is deployed (its GET
	// /v1/status, ADR-0074); nil when it was not read. GuardError says why
	// a configured guard could not be read, and is "" without one.
	Guard      *sdk.DeploymentStatus
	GuardError string
	// Coverage is what the configuration is rated with, as `cigua coverage`
	// and the operator build it (CoverageInputs). Nil: the console rates
	// the detectors its scorecards name (BuildCoverage).
	Coverage *app.CoverageInput
	// CoverageError says why Coverage could not be read (a plugins file or
	// plugin index that does not load): every id is then not measured,
	// never rated from the scorecards alone.
	CoverageError string
	Warnings      []string
}

// ReportResult is one PolicyReport result.
type ReportResult struct {
	Namespace, Policy, Rule, Result, Severity, Message, Resource, Remediation string
	// AssetID is the id of the asset the result is about, when the report
	// names it; "" for a report written before it did.
	AssetID string
}

// Metrics are guard aggregates over Window.
type Metrics struct {
	Window        string
	Verdicts      map[string]float64 // action -> count
	TopDetections []Count
	Hourly        []Bucket // oldest first; empty when the range query failed
	GuardReplicas int      // guard replicas Prometheus scrapes; 0: not known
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

// TableTime is the layout of a Table's time column.
const TableTime = "2006-01-02 15:04:05Z"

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
	// Explanation is the decision in plain sentences (activity.Explain):
	// the outcome, then why. It names arguments, never their values.
	Explanation activity.Explanation
	Approval    string
	Grant       string
	Actor       string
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
