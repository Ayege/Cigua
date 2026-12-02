package ports

import (
	"context"
	"time"

	"github.com/thureon/thureon/core/domain"
)

// DetectorRef describes one inline detector plugin.
type DetectorRef struct {
	Name       string
	Version    string               // plugin version (from Describe)
	Detections []domain.DetectionID // catalog ids it implements (from Describe)
	Directions []domain.Direction   // empty means all
}

// DetectResult is a detector's answer.
type DetectResult struct {
	Detections []domain.Detection
	Redacted   []byte // optional replacement content
}

// DetectorRunner runs inline detector plugins (gRPC Detector contract), as
// local processes/containers in CLI mode or as Pods in the cluster.
type DetectorRunner interface {
	Detectors() []DetectorRef
	Detect(ctx context.Context, detector string, c domain.Content) (DetectResult, error)
}

// ScanTarget is something a batch scanner inspects.
type ScanTarget struct {
	Kind   string // "path", "model", "mcp_config", "skill", "agents_md", "image"
	Ref    string // local path, URL or OCI reference
	Config map[string]string
}

// ScannerRef describes one batch scanner plugin.
type ScannerRef struct {
	Name    string
	Version string   // plugin version, when known
	Kinds   []string // target kinds it handles
}

// ScannerRunner runs batch Scanner plugins (THUREON_TARGET in, findings out).
type ScannerRunner interface {
	Scanners() []ScannerRef
	Scan(ctx context.Context, scanner string, t ScanTarget) ([]domain.Finding, error)
}

// PolicyDecider evaluates a rule of the Rego bundle (e.g. "thureon/runtime/decision").
// Inputs are plain maps so the contract with Rego stays visible in the use case.
type PolicyDecider interface {
	Decide(ctx context.Context, rule string, input map[string]any) (domain.Decision, error)
}

// FindingPublisher emits findings (CloudEvents/OCSF on the bus, stdout, SARIF...).
type FindingPublisher interface {
	Publish(ctx context.Context, findings ...domain.Finding) error
}

// AssetStore persists discovered assets.
type AssetStore interface {
	Put(ctx context.Context, assets ...domain.Asset) error
	List(ctx context.Context) ([]domain.Asset, error)
}

// InventorySource discovers assets (Kubernetes, cloud, filesystem, traffic).
type InventorySource interface {
	Name() string
	Discover(ctx context.Context) ([]domain.Asset, error)
}

// AttestationSigner signs and verifies in-toto statements as DSSE envelopes.
type AttestationSigner interface {
	Sign(ctx context.Context, s domain.Statement) (domain.Envelope, error)
	Verify(ctx context.Context, e domain.Envelope) (domain.Statement, error)
}

// Artifact is a fetched artifact available locally.
type Artifact struct {
	Ref    string
	Path   string
	Digest string // sha256:<hex>
}

// ArtifactFetcher resolves a reference (path, OCI, URL) to a local artifact.
type ArtifactFetcher interface {
	Fetch(ctx context.Context, ref string) (Artifact, error)
}

// TargetAdapter connects red-team campaigns to a system under test.
type TargetAdapter interface {
	Name() string
	Send(ctx context.Context, conversation []domain.Turn) (string, error)
}

// TrustStore persists trust decisions keyed by digest.
type TrustStore interface {
	Get(ctx context.Context, digest string) (domain.TrustDecision, bool, error)
	Put(ctx context.Context, d domain.TrustDecision) error
	List(ctx context.Context) ([]domain.TrustDecision, error)
}

// ApprovalStore persists human-approval requests.
type ApprovalStore interface {
	Create(ctx context.Context, a domain.Approval) error
	Get(ctx context.Context, id string) (domain.Approval, bool, error)
	FindByHash(ctx context.Context, hash string) ([]domain.Approval, error)
	Update(ctx context.Context, a domain.Approval) error
	List(ctx context.Context, status domain.ApprovalStatus) ([]domain.Approval, error)
}

// Clock abstracts time for deterministic tests.
type Clock interface{ Now() time.Time }

// IDGen produces unique ids.
type IDGen interface{ NewID() string }

// ScorecardStore persists Thureon Bench scorecards (one per detector, version
// and suite). It feeds the plugin index, `detector: auto` and the upgrade gate.
type ScorecardStore interface {
	Put(ctx context.Context, s domain.Scorecard) error
	// Latest returns the most recent scorecard for a detector on a suite.
	Latest(ctx context.Context, detector, suite string) (domain.Scorecard, bool, error)
	List(ctx context.Context) ([]domain.Scorecard, error)
}

// AdvisorySource returns published advisories (vulnerabilities and malicious
// packages) for packages. An empty PackageRef.Version asks for every
// advisory of the package.
type AdvisorySource interface {
	Name() string
	Query(ctx context.Context, pkgs []domain.PackageRef) ([]domain.Advisory, error)
}

// AdvisoryStore is the local threat-intel cache, so scans and posture work
// offline and in air-gapped clusters between syncs.
type AdvisoryStore interface {
	// Put inserts or replaces advisories by ID.
	Put(ctx context.Context, advs ...domain.Advisory) error
	List(ctx context.Context) ([]domain.Advisory, error)
}
